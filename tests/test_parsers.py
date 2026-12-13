"""A scanned repository must not be able to stall the parsers."""
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from sbomapp import parsers


def parse(text):
    d = Path(tempfile.mkdtemp())
    try:
        (d / "mix.exs").write_text(text, encoding="utf-8")
        ctx = parsers.discover(str(d), network=False)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return ctx


class MixExs(unittest.TestCase):
    def test_reads_dependencies(self):
        ctx = parse('defmodule A do\n  defp deps do\n    [{:plug, "1.2.3"},\n     {:credo, "~> 1.0", only: [:dev, :test]},\n'
                    '     {:ui, path: "../ui"}]\n  end\nend\n')
        self.assertEqual(ctx.direct_names["Hex"], {"plug"})
        self.assertEqual(ctx.dev_direct_names["Hex"], {"credo"})
        self.assertIn(("Hex", "ui"), ctx.first_party)

    def test_crafted_files_finish_quickly(self):
        started = time.time()
        parse("defp deps do\n{:a," + "[]" * 5000 + "\n  end\n")
        parse("def deps do\n" * 20000)
        self.assertLess(time.time() - started, 10)


if __name__ == "__main__":
    unittest.main()
