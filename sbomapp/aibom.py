"""AI bill of materials: model files, model and dataset references, AI libraries and their risks.

Model files are NEVER loaded or deserialised. Pickle streams are only disassembled with `pickletools.genops`,
which reads opcodes without executing anything. Training data and intended use cannot be derived from code and
are not guessed.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import pickletools
import re
import zipfile
import zlib
from urllib.parse import quote

from .licenses import classify
from .util import HttpError, cache_get, cache_put, http_json, read_text

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "site-packages", "__pycache__", ".tox"}
SOURCE_EXT = (".py", ".ipynb", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".java", ".kt", ".go", ".rb", ".cs", ".yaml", ".yml", ".toml")
MAX_SOURCE = 2_000_000
MAX_SCAN = 50_000_000        # bytes of a model file inspected for pickle imports
MAX_FILES = 40_000

# extension -> (format, how it can hurt)
MODEL_EXT = {
    ".safetensors": ("safetensors", "data-only"), ".onnx": ("ONNX", "data-only"), ".gguf": ("GGUF", "data-only"),
    ".ggml": ("GGML", "data-only"), ".tflite": ("TensorFlow Lite", "data-only"), ".mlmodel": ("Core ML", "data-only"),
    ".task": ("MediaPipe task", "data-only"), ".pb": ("TensorFlow graph", "data-only"),
    ".pkl": ("pickle", "can-run-code"), ".pickle": ("pickle", "can-run-code"), ".joblib": ("joblib (pickle)", "can-run-code"),
    ".pt": ("PyTorch", "can-run-code"), ".pth": ("PyTorch", "can-run-code"), ".ckpt": ("checkpoint", "can-run-code"),
    ".h5": ("Keras HDF5", "can-run-code"), ".hdf5": ("HDF5", "can-run-code"), ".keras": ("Keras", "can-run-code"),
}
DANGEROUS_MODULES = {"os", "posix", "nt", "subprocess", "sys", "shutil", "socket", "pty", "runpy", "importlib",
                     "ctypes", "webbrowser", "multiprocessing", "requests", "urllib", "http", "code", "pip"}
DANGEROUS_BUILTINS = {"eval", "exec", "compile", "__import__", "open", "getattr", "input", "breakpoint"}

AI_LIBRARIES = {
    "PyPI": {"torch", "torchvision", "torchaudio", "tensorflow", "tensorflow-intel", "tensorflow-cpu", "keras", "jax", "jaxlib",
             "transformers", "diffusers", "tokenizers", "huggingface-hub", "datasets", "accelerate", "peft", "trl",
             "sentence-transformers", "scikit-learn", "xgboost", "lightgbm", "catboost", "onnx", "onnxruntime", "mediapipe",
             "ultralytics", "spacy", "nltk", "gensim", "safetensors", "vllm", "llama-cpp-python", "openai", "anthropic",
             "google-generativeai", "google-genai", "mistralai", "cohere", "boto3-bedrock", "ollama", "litellm",
             "langchain", "langchain-core", "langchain-openai", "langchain-community", "langgraph", "llama-index",
             "llama-index-core", "crewai", "autogen-agentchat", "semantic-kernel", "guidance", "dspy-ai", "mlflow"},
    "npm": {"openai", "@anthropic-ai/sdk", "@google/generative-ai", "@google/genai", "@mistralai/mistralai", "cohere-ai",
            "ollama", "langchain", "@langchain/core", "@langchain/openai", "llamaindex", "ai", "@ai-sdk/openai",
            "@huggingface/inference", "@huggingface/transformers", "@xenova/transformers", "@tensorflow/tfjs",
            "@tensorflow/tfjs-node", "onnxruntime-node", "onnxruntime-web", "@mediapipe/tasks-vision"},
}
AI_PREFIXES = {
    "Maven": ("org.springframework.ai:", "dev.langchain4j:", "com.openai:", "com.anthropic:", "ai.djl", "org.tensorflow:",
              "com.google.mediapipe:", "org.deeplearning4j:", "com.microsoft.onnxruntime:"),
    "NuGet": ("microsoft.ml", "openai", "anthropic", "microsoft.semantickernel", "torchsharp", "azure.ai."),
}
HF_LICENSES = {"apache-2.0": "Apache-2.0", "mit": "MIT", "bsd-3-clause": "BSD-3-Clause", "bsd-2-clause": "BSD-2-Clause",
               "gpl-3.0": "GPL-3.0-only", "lgpl-3.0": "LGPL-3.0-only", "agpl-3.0": "AGPL-3.0-only", "mpl-2.0": "MPL-2.0",
               "cc-by-4.0": "CC-BY-4.0", "cc-by-sa-4.0": "CC-BY-SA-4.0", "cc0-1.0": "CC0-1.0",
               "cc-by-nc-4.0": "CC-BY-NC-4.0", "unlicense": "Unlicense"}

_ID = r"[A-Za-z0-9][\w.\-]{0,95}(?:/[A-Za-z0-9][\w.\-]{0,95})?"
_REF_PATTERNS = [  # (kind, regex with group 1 = id)
    ("model", re.compile(rf"""(?:from_pretrained|SentenceTransformer|CrossEncoder|snapshot_download|InferenceClient)\(\s*(?:repo_id\s*=\s*|model\s*=\s*)?["']({_ID})["']""")),
    ("model", re.compile(rf"""hf_hub_download\([^)]*?repo_id\s*=\s*["']({_ID})["']""")),
    ("model", re.compile(rf"""\bpipeline\([^)]*?\bmodel\s*=\s*["']({_ID})["']""")),
    ("dataset", re.compile(rf"""\bload_dataset\(\s*(?:path\s*=\s*)?["']({_ID})["']""")),
]
_HOSTED = re.compile(r"""["']((?:gpt-[345][\w.\-]*|o[134]-(?:mini|preview|pro)|claude-(?:opus|sonnet|haiku|fable|mythos|instant|[234])[\w.\-]*|gemini-\d[\w.\-]*|text-embedding-[\w.\-]+|dall-e-\d|whisper-1|(?:mistral|mixtral|codestral)-[\w.\-]*(?:latest|\d)[\w.\-]*))["']""")
_HOSTED_PROVIDER = (("gpt", "OpenAI"), ("o1-", "OpenAI"), ("o3-", "OpenAI"), ("o4-", "OpenAI"), ("text-embedding", "OpenAI"),
                    ("dall-e", "OpenAI"), ("whisper", "OpenAI"), ("claude", "Anthropic"), ("gemini", "Google"),
                    ("mi", "Mistral"), ("codestral", "Mistral"))


def _rel(root, path):
    return os.path.relpath(path, root).replace("\\", "/")


def _walk(root):
    real_root = os.path.realpath(root)
    n = 0
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            path = os.path.join(folder, name)
            if os.path.islink(path) or not os.path.realpath(path).startswith(real_root + os.sep):
                continue
            n += 1
            if n > MAX_FILES:
                return
            yield path


# ---------------------------------------------------------------- model files
def _pickle_imports(data: bytes):
    """Modules.names a pickle stream would import. Returns (imports, complete). Nothing is executed."""
    found, strings, complete = set(), [], False
    try:
        for op, arg, _pos in pickletools.genops(io.BytesIO(data)):
            if op.name == "GLOBAL":
                found.add(arg.replace(" ", ".", 1))
            elif op.name == "STACK_GLOBAL" and len(strings) >= 2:
                found.add(f"{strings[-2]}.{strings[-1]}")
            elif isinstance(arg, str) and "UNICODE" in op.name:
                strings.append(arg)
            elif op.name == "STOP":
                complete = True
    except Exception:  # truncated, embedded raw arrays (joblib) or not a pickle
        pass
    return found, complete


def _dangerous(imports):
    bad = []
    for item in imports:
        module, _, name = item.rpartition(".")
        top = module.split(".")[0]
        if top in DANGEROUS_MODULES or (top in ("builtins", "__builtin__") and name in DANGEROUS_BUILTINS):
            bad.append(item)
    return sorted(bad)


def _decompress(data: bytes) -> bytes:
    try:
        if data[:2] == b"\x1f\x8b":
            return gzip.GzipFile(fileobj=io.BytesIO(data)).read(MAX_SCAN)
        if data[:1] == b"\x78":
            return zlib.decompressobj().decompress(data, MAX_SCAN)
    except (OSError, zlib.error, EOFError):
        pass
    return data


def inspect_pickle(path: str, ext: str):
    """(dangerous imports, inspected completely) for pickle-based formats."""
    try:
        if zipfile.is_zipfile(path):
            bad, complete = [], True
            with zipfile.ZipFile(path) as z:
                members = [i for i in z.infolist() if i.filename.endswith(".pkl")]
                if not members:
                    return [], False
                for info in members[:20]:
                    with z.open(info) as fh:
                        imports, done = _pickle_imports(fh.read(MAX_SCAN))
                    bad += _dangerous(imports)
                    complete &= done
            return sorted(set(bad)), complete
        if ext in (".h5", ".hdf5", ".keras"):
            return [], False
        with open(path, "rb") as fh:
            data = fh.read(MAX_SCAN)
        imports, complete = _pickle_imports(_decompress(data))
        return _dangerous(imports), complete
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError):
        return [], False


def _describe_file(root, path, ext):
    fmt, safety = MODEL_EXT[ext]
    item = {"path": _rel(root, path), "name": os.path.basename(path), "format": fmt, "safety": safety,
            "size": os.path.getsize(path), "sha256": None, "lfs": False, "imports": [], "inspected": None}
    with open(path, "rb") as fh:
        head = fh.read(512)
    if head.startswith(b"version https://git-lfs.github.com/spec/"):
        oid = re.search(rb"oid sha256:([0-9a-f]{64})", head)
        size = re.search(rb"size (\d+)", head)
        item.update(lfs=True, sha256=oid.group(1).decode() if oid else None, size=int(size.group(1)) if size else None)
        return item
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            digest.update(chunk)
    item["sha256"] = digest.hexdigest()
    if safety == "can-run-code":
        item["imports"], item["inspected"] = inspect_pickle(path, ext)
        if item["imports"]:
            item["safety"] = "dangerous"
    return item


# ---------------------------------------------------------------- code
def _source_text(path):
    text = read_text(path)
    if path.endswith(".ipynb"):
        try:
            cells = json.loads(text).get("cells", [])
            text = "\n".join("".join(c.get("source", [])) for c in cells if c.get("cell_type") == "code")
        except (ValueError, AttributeError, TypeError):
            return ""
    # blank out whole-line comments, keeping line numbers
    return "\n".join("" if line.lstrip().startswith(("#", "//", "*")) else line for line in text.split("\n"))


def _call_args(text, start):
    """Text of the call that begins at `start`, up to its closing parenthesis."""
    depth, i = 0, text.find("(", start)
    for j in range(i, min(len(text), i + 600)):
        depth += {"(": 1, ")": -1}.get(text[j], 0)
        if depth == 0:
            return text[i:j + 1]
    return text[i:i + 600]


def scan_code(root, paths):
    refs, risks = {}, []

    def add_ref(kind, ident, rel, line, **extra):
        r = refs.setdefault((kind, ident), {"kind": kind, "id": ident, "uses": [], "revision": None, **extra})
        if len(r["uses"]) < 10:
            r["uses"].append({"file": rel, "line": line})
        return r

    def risk(level, title, rel, line, code):
        risks.append({"level": level, "title": title, "file": rel, "line": line, "code": code.strip()[:160]})

    for path in paths:
        if not path.lower().endswith(SOURCE_EXT) or os.path.getsize(path) > MAX_SOURCE:
            continue
        rel, text = _rel(root, path), _source_text(path)
        lines = text.split("\n")
        line_of = lambda pos: text.count("\n", 0, pos) + 1
        for kind, pattern in _REF_PATTERNS:
            for m in pattern.finditer(text):
                ident = m.group(1)
                if os.path.exists(os.path.join(root, ident)) or os.path.exists(os.path.join(os.path.dirname(path), ident)):
                    continue  # a local folder, not a download
                r = add_ref(kind, ident, rel, line_of(m.start()), source="Hugging Face")
                pin = re.search(r"""revision\s*=\s*["']([0-9a-f]{40})["']""", _call_args(text, m.start()))
                if pin:
                    r["revision"] = pin.group(1)
                else:
                    r["unpinned"] = True
                    risk("medium", f"Unpinned download of {kind} '{ident}': it can change without your code changing",
                         rel, line_of(m.start()), lines[line_of(m.start()) - 1])
        for m in _HOSTED.finditer(text):
            ident = m.group(1)
            provider = next((p for prefix, p in _HOSTED_PROVIDER if ident.startswith(prefix)), "unknown")
            add_ref("hosted", ident, rel, line_of(m.start()), source=provider)
        if not path.lower().endswith((".py", ".ipynb")):
            continue
        for n, line in enumerate(lines, 1):
            if re.search(r"trust_remote_code\s*=\s*True", line):
                risk("high", "trust_remote_code=True runs code downloaded with the model", rel, n, line)
            if re.search(r"\b(pickle|cPickle|dill|joblib)\.loads?\(", line):
                risk("medium", "Loading a pickle or joblib file runs code from it: only load files you trust", rel, n, line)
            if re.search(r"allow_pickle\s*=\s*True", line):
                risk("medium", "allow_pickle=True lets a data file run code", rel, n, line)
        for m in re.finditer(r"\btorch\.load\(", text):
            call, n = _call_args(text, m.start()), line_of(m.start())
            if re.search(r"weights_only\s*=\s*False", call):
                risk("medium", "torch.load(weights_only=False) runs code from the model file", rel, n, lines[n - 1])
            elif "weights_only" not in call:
                risk("low", "torch.load without weights_only is safe only on PyTorch 2.6 or later", rel, n, lines[n - 1])
    return list(refs.values()), risks


# ---------------------------------------------------------------- libraries and licences
def ai_libraries(components: dict) -> list:
    out = []
    for key, c in components.items():
        name = c.name.lower()
        if name in AI_LIBRARIES.get(c.ecosystem, ()) or name.startswith(AI_PREFIXES.get(c.ecosystem, ("\0",))):
            c.extra["ai_library"] = True
            out.append({"key": key, "name": c.name, "version": c.version, "ecosystem": c.ecosystem, "license": c.license})
    return sorted(out, key=lambda x: x["name"].lower())


def _hf_info(kind: str, ident: str):
    if not re.fullmatch(_ID, ident):
        return None
    cached = cache_get("hf", f"{kind}:{ident}", 7 * 86400)
    if cached is not None:
        return cached
    section = "datasets" if kind == "dataset" else "models"
    try:
        data = http_json(f"https://huggingface.co/api/{section}/{quote(ident, safe='/')}", retries=1, timeout=20)
    except HttpError:
        return None
    if not isinstance(data, dict):
        return None
    card = data.get("cardData") or {}
    lic = card.get("license") or next((t[8:] for t in data.get("tags", []) if str(t).startswith("license:")), None)
    info = {"license": lic[0] if isinstance(lic, list) and lic else lic, "latest_revision": data.get("sha"),
            "task": data.get("pipeline_tag")}
    cache_put("hf", f"{kind}:{ident}", info)
    return info


def add_licences(refs, log):
    looked = 0
    for r in refs:
        if r["kind"] == "hosted":
            r["license"], r["license_class"] = f"{r['source']} service terms", "non-oss"
            continue
        info = _hf_info(r["kind"], r["id"])
        if info:
            looked += 1
            lic = str(info.get("license") or "") or None
            r["license"] = HF_LICENSES.get(lic, lic) if lic else None
            r["latest_revision"], r["task"] = info.get("latest_revision"), info.get("task")
        r["license_class"] = classify(r.get("license"))
    if looked:
        log(f"AI-BOM: licences looked up on Hugging Face for {looked} model(s)/dataset(s)")


# ---------------------------------------------------------------- entry points
def scan(root: str, components: dict, log=lambda m: None, lookup: bool = True) -> dict:
    paths = list(_walk(root))
    models = []
    for path in paths:
        ext = os.path.splitext(path)[1].lower()
        if ext in MODEL_EXT:
            try:
                models.append(_describe_file(root, path, ext))
            except OSError:
                continue
    refs, risks = scan_code(root, paths)
    for m in models:
        if m["safety"] == "dangerous":
            risks.append({"level": "high", "title": f"Model file imports {', '.join(m['imports'][:4])} when loaded: "
                          "treat it as malicious until proven otherwise", "file": m["path"], "line": 1, "code": ""})
        elif m["safety"] == "can-run-code":
            risks.append({"level": "medium", "title": f"{m['format']} model can run code when loaded; prefer safetensors or ONNX",
                          "file": m["path"], "line": 1, "code": ""})
    if lookup:
        add_licences(refs, log)
    else:
        for r in refs:
            r["license_class"] = "unknown"
    libraries = ai_libraries(components)
    risks.sort(key=lambda r: ({"high": 0, "medium": 1, "low": 2}[r["level"]], r["file"], r["line"]))
    result = {"models": models, "references": refs, "libraries": libraries, "risks": risks[:200]}
    if models or refs or libraries:
        log(f"AI-BOM: {len(models)} model file(s), {len(refs)} model/dataset reference(s), "
            f"{len(libraries)} AI libraries, {len(risks)} risk(s)")
    return result


def counts(ai: dict) -> dict:
    return {"model_files": len(ai["models"]),
            "references": sum(1 for r in ai["references"] if r["kind"] != "dataset"),
            "datasets": sum(1 for r in ai["references"] if r["kind"] == "dataset"),
            "libraries": len(ai["libraries"]),
            "high_risks": sum(1 for r in ai["risks"] if r["level"] == "high"),
            "risks": len(ai["risks"])}


def _props(pairs):
    return [{"name": f"reachlight:ai:{k}", "value": str(v)} for k, v in pairs if v not in (None, "", [])]


def add_to_bom(bom: dict, ai: dict) -> dict:
    """Add models and datasets as CycloneDX 1.6 components and mark AI libraries."""
    library_keys = {(x["name"].lower(), x["version"]) for x in ai["libraries"]}
    for c in bom.get("components", []):
        full = f"{c['group']}:{c['name']}" if c.get("group") else c["name"]
        if (full.lower(), c.get("version")) in library_keys or (c["name"].lower(), c.get("version")) in library_keys:
            c.setdefault("properties", []).extend(_props([("kind", "library")]))
    added = []
    for m in ai["models"]:
        item = {"type": "machine-learning-model", "bom-ref": f"model-file:{m['path']}", "name": m["name"],
                "modelCard": {"properties": _props([("format", m["format"]), ("safety", m["safety"])])},
                "properties": _props([("source", "file"), ("format", m["format"]), ("safety", m["safety"]),
                                      ("size", m["size"]), ("git-lfs", "true" if m["lfs"] else None),
                                      ("imports", ", ".join(m["imports"]))]),
                "evidence": {"occurrences": [{"location": m["path"]}]}}
        if m["sha256"]:
            item["version"] = m["sha256"][:12]
            item["hashes"] = [{"alg": "SHA-256", "content": m["sha256"]}]
        added.append(item)
    for r in ai["references"]:
        dataset = r["kind"] == "dataset"
        item = {"type": "data" if dataset else "machine-learning-model", "bom-ref": f"ai-{r['kind']}:{r['id']}",
                "name": r["id"],
                "properties": _props([("source", r["source"]), ("hosted", "true" if r["kind"] == "hosted" else None),
                                      ("pinned", None if r["kind"] == "hosted" else str(bool(r["revision"])).lower()),
                                      ("latest-revision", r.get("latest_revision")), ("task", r.get("task"))]),
                "evidence": {"occurrences": [{"location": u["file"], "line": u["line"]} for u in r["uses"]]}}
        if r["revision"]:
            item["version"] = r["revision"]
        if r["kind"] == "model":
            version = f"@{r['revision']}" if r["revision"] else ""
            item["purl"] = f"pkg:huggingface/{quote(r['id'], safe='/')}{version}"
        if dataset:
            item["data"] = [{"type": "dataset", "name": r["id"]}]
        if r.get("license"):
            spdx = r["license"] in HF_LICENSES.values()
            item["licenses"] = [{"license": {"id": r["license"]} if spdx else {"name": r["license"]}}]
        added.append(item)
    if added:
        bom.setdefault("components", []).extend(added)
        root = (bom.get("metadata", {}).get("component") or {}).get("bom-ref")
        for dep in bom.get("dependencies", []):
            if dep.get("ref") == root:
                dep.setdefault("dependsOn", []).extend(a["bom-ref"] for a in added)
    return bom
