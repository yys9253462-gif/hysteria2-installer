"""unit_suspended 的作用域回归测试（2026-10-26）。

真实故障（生产实测）：
  12 台节点批量升级到 ca3272ce 之后，在面板点「启用 VLESS Encryption」返回
    节点门户报错: name 'unit_suspended' is not defined

当前 unit_suspended 由 serve() 创建，其他作用域需要使用模块的 _unit_suspended。
用 Python 的符号表检查作用域，避免被内嵌脚本中的同名函数或注释误导。
"""
import symtable
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal


class TestUnitSuspendedScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = Path(portal.__file__).read_text(encoding='utf-8')
        cls.table = symtable.symtable(source, portal.__file__, 'exec')

    def test_unit_suspended_resolves_in_its_lexical_scope(self):
        tables = [self.table]
        offenders = []
        while tables:
            table = tables.pop()
            tables.extend(table.get_children())
            if 'unit_suspended' in table.get_identifiers():
                symbol = table.lookup('unit_suspended')
                if symbol.is_referenced() and symbol.is_global():
                    offenders.append((table.get_name(), table.get_lineno()))
        self.assertEqual(offenders, [], '模块级代码不能引用仅存在于 serve 内的 unit_suspended')

    def test_module_level_fallback_exists(self):
        self.assertTrue(callable(portal._unit_suspended))
        serve = next(t for t in self.table.get_children() if t.get_name() == 'serve')
        binding = serve.lookup('_unit_suspended')
        self.assertTrue(binding.is_declared_global() and binding.is_assigned())

    def test_apply_xray_config_with_meter_is_importable(self):
        """该函数在模块级必须可调用（不能因为引用未定义名而在调用时炸）。"""
        self.assertTrue(callable(getattr(portal, 'apply_xray_config_with_meter', None)),
                        'apply_xray_config_with_meter 未定义在模块级')


if __name__ == '__main__':
    unittest.main()
