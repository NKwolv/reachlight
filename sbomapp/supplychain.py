"""Supply-chain signals beyond CVEs.

* Malicious packages: OSV carries the OpenSSF Malicious Packages feed (MAL-* ids). Any match is a P1.
* Install scripts: npm packages that run preinstall/install/postinstall scripts (package-lock `hasInstallScript`).
* Possible typosquats: names one edit away from a very popular package in the same ecosystem.
  This is a heuristic hint, not a verdict; it never changes a finding's priority on its own.
"""
from __future__ import annotations

from .util import pep503

POPULAR = {
    "npm": """react react-dom vue angular svelte preact next nuxt express koa fastify hapi lodash underscore ramda moment dayjs
        date-fns axios request node-fetch got superagent chalk commander yargs minimist debug dotenv uuid nanoid classnames
        webpack rollup vite esbuild parcel babel-core @babel/core typescript ts-node eslint prettier jest mocha chai sinon
        jasmine karma cypress playwright puppeteer jquery bootstrap tailwindcss postcss autoprefixer sass less styled-components
        redux mobx rxjs immer zod yup joi ajv graphql apollo-server socket.io ws cors helmet body-parser cookie-parser
        jsonwebtoken bcrypt bcryptjs passport mongoose sequelize typeorm prisma knex pg mysql mysql2 redis ioredis
        sqlite3 bluebird async q glob rimraf mkdirp fs-extra chokidar nodemon pm2 cross-env concurrently semver
        yaml js-yaml xml2js cheerio jsdom marked markdown-it highlight.js d3 chart.js three lodash.merge qs
        colors inquirer ora boxen execa shelljs tslib core-js regenerator-runtime web-vitals electron sharp multer
        formidable busboy nodemailer winston pino morgan bunyan handlebars ejs pug mustache nunjucks""".split(),
    "PyPI": """requests urllib3 idna certifi charset-normalizer six setuptools pip wheel numpy pandas scipy matplotlib seaborn
        scikit-learn tensorflow torch keras django flask fastapi starlette uvicorn gunicorn celery redis sqlalchemy alembic
        psycopg2 psycopg2-binary pymysql boto3 botocore s3transfer awscli pyyaml jinja2 markupsafe werkzeug click itsdangerous
        pytest coverage tox black flake8 pylint mypy isort attrs pydantic python-dateutil pytz tzdata packaging pyparsing
        cryptography pyopenssl cffi pycparser paramiko bcrypt pyjwt oauthlib requests-oauthlib httpx httpcore aiohttp
        beautifulsoup4 lxml html5lib pillow opencv-python tqdm rich colorama termcolor docutils sphinx pygments
        protobuf grpcio google-api-core google-auth openai anthropic langchain transformers tokenizers huggingface-hub
        selenium playwright scrapy twisted tornado gevent greenlet simplejson ujson orjson msgpack pyzmq
        networkx sympy nltk spacy gensim xgboost lightgbm statsmodels plotly dash bokeh streamlit jupyter notebook
        ipython ipykernel virtualenv pipenv poetry filelock platformdirs typing-extensions wrapt decorator""".split(),
    "RubyGems": """rails rack rake bundler nokogiri json activesupport activerecord actionpack puma sinatra devise rspec
        rubocop sidekiq redis pg mysql2 sqlite3 thor tzinfo i18n faraday httparty rest-client aws-sdk-core jwt bcrypt""".split(),
    "crates.io": """serde serde_json tokio rand clap regex log anyhow thiserror syn quote proc-macro2 reqwest hyper futures
        chrono lazy_static once_cell bytes itertools libc base64 uuid tracing env_logger rayon""".split(),
}
_POP_NORM = {eco: {(pep503(n) if eco == "PyPI" else n.lower()) for n in names} for eco, names in POPULAR.items()}


def _osa_distance(a: str, b: str, limit: int = 2) -> int:
    """Optimal string alignment (Damerau-Levenshtein) distance, early-exit above `limit`."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def typosquat_of(eco: str, name: str) -> str | None:
    pops = _POP_NORM.get(eco)
    if not pops:
        return None
    n = pep503(name) if eco == "PyPI" else name.lower()
    if n in pops or len(n) < 5:
        return None
    squashed = n.replace("-", "").replace("_", "").replace(".", "")
    for p in pops:
        if len(p) < 5:
            continue
        if squashed == p.replace("-", "").replace("_", "").replace(".", "") or _osa_distance(n, p, 1) <= 1:
            return p
    return None


def _flag(c, kind, detail):
    flags = c.extra.setdefault("flags", [])
    if not any(f["type"] == kind for f in flags):
        flags.append({"type": kind, "detail": detail})


def check_components(components: dict, log):
    n_ts = n_is = 0
    for c in components.values():
        target = typosquat_of(c.ecosystem, c.name)
        if target:
            _flag(c, "typosquat", f"name is one edit away from the popular package '{target}'; check it is the one you meant")
            n_ts += 1
        if c.extra.get("install_script"):
            _flag(c, "install-script", "runs a lifecycle script (preinstall/install/postinstall) when installed")
            n_is += 1
    if n_ts or n_is:
        log(f"Supply chain: {n_ts} possible typosquat(s), {n_is} package(s) with install scripts")


def mark_malicious(components: dict, findings_by_comp: dict, log):
    n = 0
    for key, fs in findings_by_comp.items():
        for f in fs:
            ids = [f["id"], *f.get("aliases", []), *f.get("osv_ids", [])]
            if any(i.startswith("MAL-") for i in ids):
                f["malicious"] = True
                f["severity"] = "critical"
                if not f["summary"].lower().startswith("malicious"):
                    f["summary"] = "Malicious package: " + (f["summary"] or "reported in the OpenSSF Malicious Packages feed")
                _flag(components[key], "malicious", "listed in the OpenSSF Malicious Packages feed (OSV MAL-*)")
                n += 1
    if n:
        log(f"Supply chain: {n} MALICIOUS package advisory match(es)")
