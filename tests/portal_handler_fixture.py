"""隔离测试复用真实路由。只编译 Handler 中的方法，服务、锁和存储由各夹具提供。"""
import ast
import copy
import functools
import types
from pathlib import Path


@functools.lru_cache(maxsize=1)
def _handler():
    path = Path(__file__).resolve().parents[1] / 'portal.py'
    source = path.read_text(encoding='utf-8')
    tree = ast.parse(source)
    serve = next(f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == 'serve')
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


def with_routes(fn, namespace):
    """将分发器调用的路由方法绑定到请求桩，共享原测试的可变状态和替身。"""
    routes = {}
    exec(_route_code(), namespace, routes)

    @functools.wraps(fn)
    def invoke(handler, *args, **kwargs):
        for name, route in routes.items():
            setattr(handler, name, types.MethodType(route, handler))
        return fn(handler, *args, **kwargs)

    return invoke
