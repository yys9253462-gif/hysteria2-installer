"""隔离测试复用真实路由。只编译 Handler 中的方法，服务、锁和存储由各夹具提供。"""
import ast
import copy
import functools
import types
from pathlib import Path


@functools.lru_cache(maxsize=1)
def _serve():
    path = Path(__file__).resolve().parents[1] / 'portal.py'
    source = path.read_text(encoding='utf-8')
    tree = ast.parse(source)
    serve = next(f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == 'serve')
    return source, serve


@functools.lru_cache(maxsize=1)
def _handler():
    source, serve = _serve()
    cls = next(c for c in serve.body if isinstance(c, ast.ClassDef) and c.name == 'Handler')
    return source, {n.name: n for n in cls.body if isinstance(n, ast.FunctionDef)}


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
            ('_parse_request_body_length', '_read_admin_body', '_reject_admin_request')}


def with_routes(fn, namespace):
    """将分发器调用的路由方法绑定到请求桩，共享原测试的可变状态和替身。"""
    for key, helper in request_helpers().items():
        namespace.setdefault(key, helper)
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


def load_suspension(*, subprocess, **overrides):
    """加载停用和恢复逻辑。命令执行器由调用方显式注入。"""
    import portal

    namespace = {**vars(portal), 'Path': empty_service_path, 'subprocess': subprocess, **overrides}
    names = ('_set_traffic_suspension', 'set_traffic_suspension', 'unit_suspended')
    functions = [n for n in _serve()[1].body if isinstance(n, ast.FunctionDef) and n.name in names]
    exec(compile(ast.Module(body=functions, type_ignores=[]), '<traffic-suspension>', 'exec'), namespace)
    return namespace
