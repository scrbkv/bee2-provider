"""Check the interop harness's distinction between rejection and a broken adapter."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from openssl_bee2evp_aead_interop import DECRYPT_REJECTED, run


class RejectionContract(unittest.TestCase):
    def invoke(self, status: int, published: bool = False) -> bytes:
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)

            def result(command, **_):
                if published:
                    Path(command[-1]).write_bytes(b"unexpected output")
                return subprocess.CompletedProcess(command, status, "", "")

            with patch("subprocess.run", side_effect=result):
                return run(Path("adapter"), "-", "belt-dwp256", "dec",
                           bytes(32), bytes(16), b"", b"fixture", root, succeeds=False)

    def test_explicit_rejection_without_output_passes(self):
        self.assertEqual(self.invoke(DECRYPT_REJECTED), b"")

    def test_other_statuses_fail(self):
        for status in (0, 1, 2, -15):
            with self.subTest(status=status), self.assertRaises(RuntimeError):
                self.invoke(status)

    def test_rejection_with_output_fails(self):
        with self.assertRaises(AssertionError):
            self.invoke(DECRYPT_REJECTED, published=True)


if __name__ == "__main__":
    unittest.main()
