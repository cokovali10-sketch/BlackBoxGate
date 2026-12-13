import io
import json
import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.approval import prompt_approval  # noqa: E402
from blackboxgate.__main__ import _gateway_and_token, main  # noqa: E402


class TestPromptApproval(unittest.TestCase):
    def _ask(self, answer):
        out = io.StringIO()
        result = prompt_approval("delete_file", {"path": "x"},
                                 io.StringIO(answer), out)
        self.assertIn("delete_file", out.getvalue())
        return result

    def test_yes_variants_approve(self):
        self.assertTrue(self._ask("y\n"))
        self.assertTrue(self._ask("YES\n"))

    def test_anything_else_denies(self):
        self.assertFalse(self._ask("n\n"))
        self.assertFalse(self._ask("\n"))
        self.assertFalse(self._ask(""))  # EOF


class TestApprovalWiringAndDoctor(unittest.TestCase):
    def test_tty_env_sets_callback(self):
        with mock.patch.dict(os.environ, {"BBG_APPROVAL": "tty"}):
            os.environ.pop("BBG_POLICY", None)
            gateway, _token = _gateway_and_token("t")
        self.assertIsNotNone(gateway.config.approval_callback)

    def test_doctor_ok_without_config(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("BBG_")}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(main(["doctor"]), 0)

    def test_doctor_fails_on_bad_policy(self):
        with TemporaryDirectory() as tmp:
            bad = Path(tmp) / "policy.json"
            bad.write_text("{not json", encoding="utf-8")
            with mock.patch.dict(os.environ, {"BBG_POLICY": str(bad)}):
                self.assertEqual(main(["doctor"]), 1)

    def test_doctor_ok_with_valid_policy(self):
        with TemporaryDirectory() as tmp:
            good = Path(tmp) / "policy.json"
            good.write_text(json.dumps({"tools": ["search"]}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"BBG_POLICY": str(good)}):
                self.assertEqual(main(["doctor"]), 0)


if __name__ == "__main__":
    unittest.main()
