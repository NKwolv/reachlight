"""Run with: python -m unittest discover -s tests"""
import os
import shutil
import tempfile
import unittest

from sbomapp.reachability import SourceIndex, find_symbol_uses

JAVA = """package demo;
import java.io.File;
import java.time.Duration;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

public class App {
    void run(String role) throws Exception {
        Duration d = Duration.ofSeconds(3);
        File f = new File("x");
        if ("tool".equals(role)) { }
        new ObjectMapper().readValue(role, Object.class);
    }
}
"""


class JavaSymbolMatching(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        with open(os.path.join(self.dir, "App.java"), "w", encoding="utf-8") as fh:
            fh.write(JAVA)
        self.index = SourceIndex(self.dir)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def uses(self, symbol, eco="Maven"):
        return find_symbol_uses(self.index, ["App.java"], [{"symbol": symbol, "path": None, "source": "advisory-text"}], eco)

    def test_vague_symbols_do_not_count(self):
        for symbol in ("javax.xml.datatype.Duration", "java.io.File", "equals()", "tools.jackson.core", "TypeReference"):
            self.assertEqual(self.uses(symbol), [], symbol)

    def test_real_call_is_still_found(self):
        hit = self.uses("ObjectMapper.readValue()")
        self.assertEqual(len(hit), 1)
        self.assertIn("readValue", hit[0]["code"])


if __name__ == "__main__":
    unittest.main()
