"""Run with: python -m unittest discover -s tests"""
import os
import shutil
import tempfile
import unittest

from sbomapp.parsers import discover


class ManifestEncodings(unittest.TestCase):
    def test_requirements_in_any_common_encoding(self):
        for encoding in ("utf-16", "utf-8-sig", "utf-8"):
            folder = tempfile.mkdtemp()
            try:
                with open(os.path.join(folder, "requirements.txt"), "w", encoding=encoding, newline="\r\n") as fh:
                    fh.write("absl-py==1.4.0\nrequests==2.28.2\n")
                found = {(c.name, c.version) for c in discover(folder, network=False).components.values()}
                self.assertEqual(found, {("absl-py", "1.4.0"), ("requests", "2.28.2")}, encoding)
            finally:
                shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
