"""Run with: python -m unittest discover -s tests"""
import shutil
import tempfile
import unittest

from sbomapp.parsers import ParseContext, _finalize


class DevOnlyInference(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.ctx = ParseContext(self.dir)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def add(self, name, **kw):
        return self.ctx.add("Maven", f"org.demo:{name}", "1.0", self.dir, **kw)

    def test_unlinked_bundled_libraries_are_kept(self):
        web = self.add("web", direct=True, dev=False)
        self.ctx.edge(web, self.add("web-child", direct=False))
        # found inside a bundled JAR: it has a parent in that JAR, but no path from pom.xml
        bundled = self.add("bundled", direct=False)
        self.ctx.edge(bundled, self.add("bundled-child", direct=False))
        test_lib = self.add("test-lib", direct=True, dev=True)
        self.ctx.edge(test_lib, self.add("test-helper", direct=False))
        _finalize(self.ctx)
        dev = {c.name.split(":")[1] for c in self.ctx.components.values() if c.dev}
        self.assertEqual(dev, {"test-lib", "test-helper"})


if __name__ == "__main__":
    unittest.main()
