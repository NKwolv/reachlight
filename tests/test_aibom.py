"""Run with: python -m unittest discover -s tests"""
import os
import pickle
import shutil
import tempfile
import unittest
import zipfile

from sbomapp import aibom
from sbomapp.parsers import Component

CODE = '''from transformers import AutoModel, pipeline
# AutoModel.from_pretrained("commented/out")
a = AutoModel.from_pretrained("org/unpinned-model", trust_remote_code=True)
b = AutoModel.from_pretrained("org/pinned-model", revision="0123456789abcdef0123456789abcdef01234567")
c = AutoModel.from_pretrained("./local-model")
d = load_dataset("org/some-data")
resp = client.messages.create(model="claude-opus-5-5")
w = torch.load("weights.pt", weights_only=False)
'''


class Evil:
    """Unpickling would call os.getcwd (harmless); the scanner must notice the import without loading it."""
    def __reduce__(self):
        return (os.getcwd, ())


class AiBom(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.write("app.py", CODE.encode())
        self.write("bad.pkl", pickle.dumps(Evil()))
        self.write("plain.joblib", pickle.dumps({"weights": [1.0, 2.0]}))
        self.write("model.safetensors", b"\x00" * 64)
        self.write("big.onnx", b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"a" * 64 + b"\nsize 123456\n")
        with zipfile.ZipFile(os.path.join(self.dir, "weights.pt"), "w") as z:
            z.writestr("archive/data.pkl", pickle.dumps(Evil()))
        self.ai = aibom.scan(self.dir, {
            "PyPI|torch|2.0": Component("PyPI", "torch", "2.0"), "PyPI|flask|3.0": Component("PyPI", "flask", "3.0")},
            lookup=False)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, name, data):
        with open(os.path.join(self.dir, name), "wb") as fh:
            fh.write(data)

    def test_model_files_and_safety(self):
        got = {m["name"]: m["safety"] for m in self.ai["models"]}
        self.assertEqual(got, {"bad.pkl": "dangerous", "weights.pt": "dangerous", "plain.joblib": "can-run-code",
                               "model.safetensors": "data-only", "big.onnx": "data-only"})
        lfs = next(m for m in self.ai["models"] if m["name"] == "big.onnx")
        self.assertEqual((lfs["lfs"], lfs["size"], lfs["sha256"]), (True, 123456, "a" * 64))

    def test_references_and_risks(self):
        refs = {(r["kind"], r["id"]): r for r in self.ai["references"]}
        self.assertEqual(set(refs), {("model", "org/unpinned-model"), ("model", "org/pinned-model"),
                                     ("dataset", "org/some-data"), ("hosted", "claude-opus-5-5")})
        self.assertTrue(refs[("model", "org/pinned-model")]["revision"])
        self.assertFalse(refs[("model", "org/unpinned-model")]["revision"])
        titles = " | ".join(r["title"] for r in self.ai["risks"])
        for expected in ("trust_remote_code", "weights_only=False", "org/unpinned-model", "malicious"):
            self.assertIn(expected, titles)
        self.assertNotIn("org/pinned-model", titles)

    def test_libraries_and_bom(self):
        self.assertEqual([x["name"] for x in self.ai["libraries"]], ["torch"])
        bom = aibom.add_to_bom({"metadata": {"component": {"bom-ref": "root"}}, "dependencies": [{"ref": "root"}],
                                "components": [{"name": "torch", "version": "2.0"}]}, self.ai)
        kinds = [c.get("type") for c in bom["components"]]
        self.assertEqual((kinds.count("machine-learning-model"), kinds.count("data")), (8, 1))
        self.assertIn({"name": "reachlight:ai:kind", "value": "library"}, bom["components"][0]["properties"])
        self.assertEqual(len(bom["dependencies"][0]["dependsOn"]), 9)


if __name__ == "__main__":
    unittest.main()
