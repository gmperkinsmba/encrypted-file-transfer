import plistlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from sign_local_app import sign_local_app


class SigningTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.bundle = self.home / "Sample.app"
        (self.bundle / "Contents").mkdir(parents=True)
        self.identifier = "org.example.sample"
        (self.bundle / "Contents/Info.plist").write_bytes(
            plistlib.dumps({"CFBundleIdentifier": self.identifier}))
        self.pin = self.home / ".config/macos-app-signing" / self.identifier
        self.pin.parent.mkdir(parents=True)
        self.run_command = Mock(return_value=subprocess.CompletedProcess([], 0, stderr="Signature=adhoc"))

    def sign(self):
        return sign_local_app(self.bundle, self.identifier, home=self.home, run=self.run_command)

    def test_no_pin_preserves_default(self):
        self.assertFalse(self.sign())
        self.run_command.assert_not_called()

    def test_sign_then_verify_same_identity(self):
        self.pin.write_text("a" * 40 + "\n")
        self.assertTrue(self.sign())
        self.assertEqual(self.run_command.call_count, 3)
        for call in self.run_command.call_args_list[1:]:
            self.assertTrue(call.kwargs["check"])
            self.assertIn(self.identifier, str(call.args))
            self.assertIn("A" * 40, str(call.args))

    def test_invalid_pin_and_bundle_fail_closed(self):
        self.pin.write_text("-")
        with self.assertRaises(ValueError):
            self.sign()
        self.pin.write_text("B" * 40)
        (self.bundle / "Contents/Info.plist").write_bytes(plistlib.dumps({}))
        with self.assertRaises(ValueError):
            self.sign()
        self.run_command.assert_not_called()

    def test_no_fallback_after_signing_failure(self):
        self.pin.write_text("C" * 40)
        self.run_command.side_effect = [self.run_command.return_value, subprocess.CalledProcessError(1, "codesign")]
        with self.assertRaises(subprocess.CalledProcessError):
            self.sign()
        self.assertEqual(self.run_command.call_count, 2)

    def test_other_signer_blocks_replacement(self):
        self.pin.write_text("D" * 40)
        self.run_command.side_effect = [
            subprocess.CompletedProcess([], 0, stderr="Signature size=987"),
            subprocess.CalledProcessError(1, "codesign")]
        with self.assertRaises(subprocess.CalledProcessError):
            self.sign()
        self.assertNotIn("--force", str(self.run_command.call_args_list))

    def test_missing_pin_blocks_downgrade(self):
        (self.home / "Applications" / self.bundle.name).mkdir(parents=True)
        self.run_command.return_value = subprocess.CompletedProcess([], 0, stderr="Signature size=987")
        with self.assertRaises(ValueError):
            self.sign()


if __name__ == "__main__":
    unittest.main()
