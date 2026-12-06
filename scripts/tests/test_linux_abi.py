import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    "linux_abi", Path(__file__).parents[1] / "check-linux-abi.py"
)
abi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(abi)


class GlibcRequirementsTests(unittest.TestCase):
    def test_numeric_version_order(self):
        self.assertEqual(
            abi.required_glibc("Name: GLIBC_2.9\nName: GLIBC_2.35\nName: GLIBC_2.2.5"),
            (2, 35),
        )

    def test_newer_requirement_is_not_hidden_by_other_libraries(self):
        self.assertEqual(
            abi.required_glibc("Name: GCC_4.2.0\nName: GLIBC_2.39\nName: GLIBC_2.35"),
            (2, 39),
        )

    def test_missing_and_symbolic_requirements_fail_closed(self):
        for info in (
            "",
            "Name: GLIBC_PRIVATE",
            "Name: GLIBC_ABI_DT_RELR\nName: GLIBC_2.35",
        ):
            with self.subTest(info=info), self.assertRaises(ValueError):
                abi.required_glibc(info)
