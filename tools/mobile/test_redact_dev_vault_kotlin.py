import unittest
from redact_dev_vault_kotlin import SENSITIVE_RECORDS, redact


class RedactBindingTest(unittest.TestCase):
    def fixture(self):
        return '\n'.join(f'data class {name} (\n    var `name`: kotlin.String\n) {{\n    \n    companion object\n}}\n' for name in SENSITIVE_RECORDS)

    def test_only_diagnostic_method_is_added(self):
        clean = self.fixture()
        result = redact(clean)
        for name in SENSITIVE_RECORDS:
            self.assertIn(f'override fun toString(): String = "{name}(<redacted>)"', result)
            result = result.replace(f'    override fun toString(): String = "{name}(<redacted>)"\n\n', '    \n')
        self.assertEqual(clean, result)

    def test_generation_drift_fails_closed(self):
        original = self.fixture()
        for changed in (original.replace('data class Photo', 'data class SomethingElse'), original + original,
                        original.replace('    companion object', '    different generated body')):
            with self.assertRaises(ValueError):
                redact(changed)


if __name__ == '__main__':
    unittest.main()
