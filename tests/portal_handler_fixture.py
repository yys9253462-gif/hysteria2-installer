"""隔离测试复用真实路由。只编译 Handler 中的方法，服务、锁和存储由各夹具提供。"""
import ast
import copy
import functools
import tempfile
import types
import threading
from pathlib import Path


@functools.lru_cache(maxsize=1)
def _portal_tree():
    path = Path(__file__).resolve().parents[1] / 'portal.py'
    source = path.read_text(encoding='utf-8')
    return source, ast.parse(source)


@functools.lru_cache(maxsize=1)
def _serve():
    source, tree = _portal_tree()
    serve = next(f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == 'serve')
    return source, serve


def handler_methods(tree):
    """只从真实 Handler 及其绑定的请求组取方法，防止未接入的实现误通过测试。"""
    serve = next(f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == 'serve')
    cls = next(c for c in serve.body if isinstance(c, ast.ClassDef) and c.name == 'Handler')
    factories = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}

    def composed_groups(scope, group):
        """沿实际的局部工厂绑定递归遍历，避免收集未挂入 Handler 的同名实现。"""
        yield group
        bindings = {n.targets[0].id: n.value.func.id for n in scope.body
                    if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
                    and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Name)}
        for base in group.bases:
            if base.id == 'BaseHTTPRequestHandler':
                continue
            factory = factories[bindings[base.id]]
            child = next(c for c in factory.body if isinstance(c, ast.ClassDef) and c.name == base.id)
            yield from composed_groups(factory, child)

    methods = {}
    for group in composed_groups(serve, cls):
        for method in group.body:
            if isinstance(method, ast.FunctionDef):
                if method.name in methods:
                    raise AssertionError(f'重复的请求处理方法: {method.name}')
                methods[method.name] = method
    return methods


@functools.lru_cache(maxsize=1)
def _handler():
    source, tree = _portal_tree()
    return source, handler_methods(tree)


def service_node(name):
    """加载请求方法或服务闭包，不会因单个方法在模块中的位置变化而选错。"""
    method = _handler()[1].get(name)
    if method is not None:
        return copy.deepcopy(method)
    return copy.deepcopy(next(n for n in ast.walk(_serve()[1])
                              if isinstance(n, ast.FunctionDef) and n.name == name))


def handler_node(name):
    return copy.deepcopy(_handler()[1][name])


def handler_source(name):
    source, methods = _handler()
    return ast.get_source_segment(source, methods[name])


@functools.lru_cache(maxsize=1)
def _route_code():
    methods = [fn for name, fn in _handler()[1].items() if name.startswith('_route_')]
    return compile(ast.Module(body=methods, type_ignores=[]), '<portal-routes>', 'exec')


def request_helpers():
    """只为独立编译的处理器提供生产请求校验函数，业务依赖仍由测试指定。"""
    import portal

    return {name: getattr(portal, name) for name in
            ('_parse_request_body_length', '_read_admin_body', '_reject_admin_request',
             '_user_meter_rollback', '_restore_user_fields', '_refresh_user_page',
             'clean_custom_node_name', 'validate_custom_node_name',
             'resolve_node_name', 'resolve_protocol_label',
             '_xhttp_public_params', 'xhttp_uri_for_user', 'xhttp_uris_for_user',
             'XHTTP_INBOUND_TAG', 'XHTTP_H3_INBOUND_TAG')}


def bind_account_views(namespace):
    """给独立编译的读写处理器绑定当前夹具的数据和锁。"""
    import portal

    namespace.setdefault('traffic_suspend_lock', threading.RLock())
    if 'data' in namespace and 'accounts' not in namespace:
        lock = namespace.setdefault('data_lock', threading.RLock())
        writer = namespace.setdefault('state_write_lock', threading.RLock())
        namespace['accounts'] = portal.AccountViews(namespace['data'], lock, writer)
    return namespace


def with_routes(fn, namespace):
    """将分发器调用的路由方法绑定到请求桩，共享原测试的可变状态和替身。"""
    for key, helper in request_helpers().items():
        namespace.setdefault(key, helper)
    bind_account_views(namespace)
    routes = {}
    exec(_route_code(), namespace, routes)

    @functools.wraps(fn)
    def invoke(handler, *args, **kwargs):
        for name, route in routes.items():
            setattr(handler, name, types.MethodType(route, handler))
        return fn(handler, *args, **kwargs)

    return invoke


def empty_service_path(_path):
    """无本地安装记录的服务环境，避免读取测试宿主机的真实 systemd 配置。"""
    return types.SimpleNamespace(exists=lambda: False, is_symlink=lambda: False)


def managed_gost_paths(test):
    """只为需要启停 GOST 的用例提供托管单元、二进制占位文件和归属标记。"""
    directory = tempfile.TemporaryDirectory()
    test.addCleanup(directory.cleanup)
    root = Path(directory.name)
    (root / 'gost.service').write_text('[Service]\nExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml\n')
    (root / '.hy2-gost-owned').touch()
    (root / 'gost').touch()

    def service_path(name):
        if name in ('/etc/systemd/system/gost.service', '/etc/hysteria/.hy2-gost-owned', '/usr/local/bin/gost'):
            return root / Path(name).name
        return empty_service_path(name)
    return service_path


def load_suspension(*, subprocess, **overrides):
    """加载停用和恢复逻辑。命令执行器由调用方显式注入。"""
    import portal

    namespace = {**vars(portal), 'Path': empty_service_path, 'subprocess': subprocess, **overrides}
    namespace.setdefault('state_write_lock', threading.RLock())
    names = ('_set_traffic_suspension', 'set_traffic_suspension', 'unit_suspended')
    functions = [n for n in _serve()[1].body if isinstance(n, ast.FunctionDef) and n.name in names]
    exec(compile(ast.Module(body=functions, type_ignores=[]), '<traffic-suspension>', 'exec'), namespace)
    return namespace
