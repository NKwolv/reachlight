# Reachlight

**Find the vulnerabilities your code can actually reach.**

[![Security](https://github.com/NKwolv/reachlight/actions/workflows/security.yml/badge.svg)](https://github.com/NKwolv/reachlight/actions/workflows/security.yml)
[![CodeQL](https://github.com/NKwolv/reachlight/actions/workflows/codeql.yml/badge.svg)](https://github.com/NKwolv/reachlight/actions/workflows/codeql.yml)
[![Self-scan](https://github.com/NKwolv/reachlight/actions/workflows/reachlight-self-scan.yml/badge.svg)](https://github.com/NKwolv/reachlight/actions/workflows/reachlight-self-scan.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![CycloneDX 1.6](https://img.shields.io/badge/SBOM-CycloneDX%201.6-2a86e8)
![SPDX 2.3](https://img.shields.io/badge/SBOM-SPDX%202.3-0e9f8e)

Reachlight scans a GitHub repository, a local folder or a container image. It builds an **open-source-only SBOM**,
adds vulnerabilities (OSV, NVD), exploit likelihood (**EPSS**, **CISA KEV**) and **reachability**, then ranks what to
fix first. Use it as a web app or as a CLI with policy gates in CI. An optional **Claude agent** reads your code to
double-check the riskiest findings.

> Read [SECURITY.md](SECURITY.md) before scanning private code or turning on the AI agent. Results are automated and
> can be incomplete or wrong.

It also builds an [AI-BOM](#ai-bom), looks for committed secrets, exports VEX, gates pull requests and can open
upgrade pull requests.

![Summary view: verdict, biggest risks in plain language and the work needed](docs/screenshot-summary.jpg)

**Contents:** [Quick start](#quick-start) · [Web app](#web-app) · [CLI and CI](#cli-and-ci) ·
[How findings are ranked](#how-findings-are-ranked) · [AI agent](#ai-agent-optional) · [What it scans](#what-it-scans) · [AI-BOM](#ai-bom) ·
[Automation](#automation) · [Monitoring](#monitoring) · [Settings](#settings) · [Limits](#limits) · [Development](#development)

## Quick start

You need Python 3.11+ and git. The core uses only the standard library.

```powershell
git clone https://github.com/NKwolv/reachlight.git
cd reachlight
python app.py
```

The web app opens at http://localhost:8765. From the command line:

```powershell
python reachlight.py scan https://github.com/OWASP/NodeGoat
```

## Web app

Results are split into four views, chosen in the sidebar (a top bar on phones):

| View | For | Shows |
|---|---|---|
| **Summary** | Product teams | Verdict, three biggest risks in plain language, upgrades needed, new, fixed and still-open findings since the last check, one-page summary, print to PDF |
| **Fix** | Developers | One upgrade per package with a copyable command, major-upgrade warnings and "done" ticks (kept in your browser) |
| **Investigate** | Security champions | All findings with multi-select filters, a side panel with reachability evidence, fix and advisory links, severity changes, secrets, AI-BOM, excluded items, charts |
| **Automate** | DevSecOps | Release rules, the pull-request workflow and alert channels ([details](#automation)) |

**Downloads:** a one-page HTML summary to send to others, CycloneDX 1.6, SPDX 2.3, VEX (CycloneDX and OpenVEX) and the JSON report. **New check** returns
to the form. **Your projects** shows each project once, with its latest result, a trend and earlier checks.
**Copy link** on the Summary view copies a result's address. It only opens where your Reachlight server can be reached, so
send the summary file to anyone else.

The web app words priorities as **Act now**, **Plan next**, **Backlog** and **Low**. The CLI, policy files and SARIF call them
P1 to P4.

**Fixed** means no longer reported since the previous check of the same project and branch: the package was upgraded or
removed, or the advisory was withdrawn.

**Check again** is at the bottom of **Investigate**. For a private repository, open **Private repository** in the form
and paste a read-only access token; it is used for the clone only and not stored.

### Working through findings

- **All projects** (the home page) lists every project worst first, with trend and **overdue** fixes: still open longer
  than 7 days (Act now), 30 (Plan next) or 90 (Backlog) since Reachlight first saw it.
- A finding shows **why it has its score**, what would lower it, and the **path** that brings the package into your project
  (only where the project's files record which package needs which).
- **Select several findings** to change severity, **accept the risk** (with a reason and expiry; priority and counts stay,
  it stops counting as overdue and the SBOM says `will_not_fix`) or export CSV.
- **Saved filters** and ticks are kept in your browser.
- **Ask about this report** sends the findings (not your code) to Claude and uses your API key.
- First time? The home page offers a three-step guided check.

### Changing a finding's severity

Open a finding in **Investigate** and use **Change severity**.

- A new severity (critical, high, medium or low), a reason, your name and an expiry date (at most 365 days) are required.
- Priority and risk are recalculated from the new severity. The original stays visible and on record.
- It applies to later scans of the same repository until it expires, and **Remove override** undoes it.
- It appears in the report, the CycloneDX `ratings`, `analysis.detail` and `reachlight:override:*` properties.
- Every change is logged in `data/overrides.json`.
- Malicious packages can't be downgraded. Known-exploited findings can stay high priority.

The app has no login, so the name is not verified. Overrides apply to the web app and its downloads; the CLI uses
[policy exceptions](#policy) instead.

## CLI and CI

```powershell
python reachlight.py scan .                                        # current checkout
python reachlight.py scan https://github.com/org/repo --ref v2.1   # clone and scan
python reachlight.py scan --image ghcr.io/org/app:1.4 --token-env GHCR_TOKEN
python reachlight.py scan . --sbom sbom.cdx.json --spdx sbom.spdx.json --sarif reachlight.sarif --report report.json
python reachlight.py policy-template                               # example policy file
```

Scan options: `--include-dev` (dev dependencies), `--strict-oss` (drop unknown licences), `--build-tools` (exact trees;
runs build configuration), `--token-env NAME` (private repository or registry token, read from that variable),
`--no-nvd`, `--no-licenses`, `--no-online-identify`. Outputs: `--sbom`, `--spdx`, `--sarif`, `--report`, `--vex`,
`--openvex`. Gates: `--policy`, `--fail-on`, `--fail-on-ai`, `--fail-on-secrets`, `--baseline` with `--pr-comment`.
Run `python reachlight.py scan -h` for all of them.

Exit codes: `0` passed, `1` policy failed, `2` error. `--no-fail` only reports; `--fail-on P1,P2` overrides the
priorities. A Markdown summary is added to `$GITHUB_STEP_SUMMARY`.
[docs/github-actions.yml](docs/github-actions.yml) is a ready-made workflow (pull requests, pushes, nightly; SARIF upload
and SBOM artifacts).

### Policy

`--policy reachlight-policy.json` can fail a build on chosen priorities, KEV entries, malicious packages, reachable
findings at a severity, a minimum risk score, EPSS on live paths, AI-BOM risks, committed secrets, and optionally
non-OSS licences or typosquats. A finding marked **accepted** or **not affected** in the web app is excused when the
web app tests the rules.
**Exceptions** name an advisory and/or package with a reason and an expiry date; expired ones stop applying.

## How findings are ranked

`risk = (0.45 × CVSS/10 + 0.55 × EPSS percentile) × reachability factor × 100`

**P1** ≥ 70 · **P2** ≥ 45 · **P3** ≥ 20 · otherwise **P4**. A KEV entry scores at least 90 when live (55 otherwise),
a malicious package is always P1, and use only in tests halves the score.
The repository exploit probability is `1 − ∏(1 − EPSSᵢ)`, the chance at least one is exploited within 30 days,
assuming independence.

| Reachability | Meaning | Factor |
|---|---|---|
| `reachable` | Your code calls or references the vulnerable function | 1.0 |
| `imported` | Your code loads the package; the call isn't confirmed | 0.8 |
| `unknown` | Couldn't be analysed (e.g. OS packages) | 0.7 |
| `transitive` | Pulled in by something you use | 0.6 |
| `not_imported` | No use found | 0.3 |
| `not_reachable` | Loaded, but the vulnerable function isn't called | 0.15 |

Static analysis finds imports, walks the lockfile graph, takes vulnerable symbols from OSV (or the advisory text) and
looks for them with `file:line` evidence. Python calls are resolved with `ast`; Go uses `govulncheck` when installed.
"Not imported" and "not reachable" mean no evidence was found, not that you are safe.
In CycloneDX, `reachable` maps to `exploitable`, `not_reachable` to `not_affected / code_not_reachable`, and the rest to `in_triage`.

## AI agent (optional)

For the riskiest findings, Claude (`claude-opus-5-5` by default, or set `SBOM_AI_MODEL`) explores the clone with
read-only tools (list, find, search, read) that can't leave the repository, traces call paths and returns a verdict with
file and line evidence. A medium or high confidence `reachable` / `not reachable` verdict replaces the static result.

Install it and sign in:

```powershell
python -m pip install -r requirements.txt   # anthropic 2.19.0 or later
ant auth login                              # or set ANTHROPIC_API_KEY
```

Then turn it on for a scan: switch on **Ask AI to double-check the riskiest findings** in the web form, or add `--ai`
on the command line (`--ai-max 10`, `--ai-effort low|medium|high|xhigh`).

```powershell
python reachlight.py scan . --ai --ai-max 3
```

If Claude Code warns that its own `/login` is expiring or has ended, run `/login` first, or Claude Code may switch to
this sign-in and bill your conversation to the Console organization. On Windows, Smart App Control can block the
unsigned `ant` tool; use an API key there.

Each finding costs API tokens (cap with **Max findings** and **Effort**). The code the agent reads is sent to Anthropic.
If a safety check declines a request, a fallback model is tried; if that also declines, the result is `inconclusive`.

## What it scans

<details>
<summary><b>Package managers</b></summary>

| Ecosystem | Lockfiles (exact versions) | Manifests (direct dependencies / fallback) |
|---|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` | `package.json` |
| Python | `poetry.lock`, `uv.lock`, `Pipfile.lock` | `requirements*.txt` / `.in`, `pyproject.toml`, `setup.cfg`, `setup.py` (read, never run), `Pipfile` |
| Go | — | `go.mod` (`go.sum` for modules before Go 1.17) |
| Rust | `Cargo.lock` | `Cargo.toml` |
| Ruby | `Gemfile.lock`, `gems.locked` | `Gemfile`, `gems.rb` |
| PHP | `composer.lock` | `composer.json` |
| Java / Kotlin | `gradle.lockfile` | `pom.xml`, `build.gradle(.kts)`, `*.versions.toml` |
| .NET | `packages.lock.json` | `*.csproj` / `*.fsproj` / `*.vbproj`, `packages.config`, `Directory.Packages.props` |
| Dart / Flutter | `pubspec.lock` | `pubspec.yaml` |
| Swift | `Package.resolved` | `Package.swift` |
| Elixir | `mix.lock` | `mix.exs` |

Only open-source components go into the SBOM. First-party code, git or path sources, non-OSS licences and (by
default) dev dependencies are left out and listed with the reason under **Excluded**.
Bun's binary `bun.lockb` isn't read; generate `bun.lock`.
</details>

<details>
<summary><b>C/C++ and binaries</b></summary>

| Source | Identified by | Vulnerabilities |
|---|---|---|
| Git submodules, CMake `FetchContent` / CPM | Pinned commit or tag | OSV by commit |
| Conan, vcpkg | Manifest or lockfile, vcpkg baseline | OSV by upstream commit, else NVD |
| Vendored source (`third_party/`, `vendor/`, `deps/`…) | File hashes against upstream releases, then version headers | OSV by commit, NVD fallback |
| `.jar` `.war` `.ear` `.aar` | `pom.properties`, SHA-1 on Maven Central, manifest or file name | OSV |
| `.nupkg`, .NET `.dll` | Package metadata or assembly version | OSV |
| Native `.dll` `.so` `.dylib` `.a` `.lib` | Version strings, file name, version resource | OSV, else NVD |

About 30 well-known C/C++ libraries are mapped in [knownlibs.py](sbomapp/knownlibs.py). Name-based identifications are
marked low confidence. Set `NVD_API_KEY` to speed up NVD (without it, at most 25 components are checked).
</details>

<details>
<summary><b>Container images</b></summary>

`--image nginx:1.25` or the **Container image** tab. No Docker needed; Docker Hub, GHCR, Quay and other OCI registries
work, anonymously or with `--token-env`. It reads OS packages (dpkg, apk, sqlite rpm), installed Python, npm, Ruby, .NET
and Java packages, and lockfiles. Multi-arch images default to linux/amd64.
</details>

<details>
<summary><b>Supply-chain checks</b></summary>

- **Malicious packages** from the OpenSSF feed in OSV (always P1).
- npm **install scripts**.
- **Possible typosquats** of popular packages: a hint to review, not a verdict.
</details>

<details>
<summary><b>Exact trees with build tools (opt-in)</b></summary>

**Resolve full trees with build tools** uses `go`, `mvn`, `gradle` or `dotnet` when installed. Maven, Gradle and .NET
**run the repository's build configuration**, so use it only on code you trust (see [SECURITY.md](SECURITY.md)).
Repo wrappers (`mvnw`, `gradlew`) are never run.
</details>

## AI-BOM

Every check also builds an AI bill of materials, shown under **Investigate → AI-BOM** and included in the CycloneDX SBOM.

| Found | How | In CycloneDX |
|---|---|---|
| Model files (`.safetensors`, `.onnx`, `.gguf`, `.tflite`, `.task`, `.pkl`, `.joblib`, `.pt`, `.h5`, `.keras` and others) | Hash, format and size; Git LFS pointers are read, not downloaded | `machine-learning-model` |
| Models and datasets named in code (Hugging Face loaders, hosted model names) | Source patterns, with file and line | `machine-learning-model`, `data` |
| AI libraries | Package names | `reachlight:ai:kind = library` |
| Licences | Hugging Face for public models and datasets | `licenses` |

**Risks flagged:** pickle-based files (loading can run code), files whose pickle imports modules such as `os` or
`subprocess`, `trust_remote_code=True`, `torch.load(weights_only=False)`, `pickle` or `joblib` loading, and downloads not
pinned to a revision. Model files are **never loaded**; pickle streams are only disassembled. A file with no flag is not
proven safe.

Detection is pattern-based: names built at run time or kept in configuration can be missed. Training data, evaluation
and intended use can't be derived from code. Container image scans don't extract model files.

## Automation

The **Automate** view and the CLI cover the steps after a check.

| Feature | In the app | On the command line |
|---|---|---|
| Upgrade pull request | **Fix → Open pull request…** (preview, then confirm) | — |
| Release rules | **Automate → Release check**; download `reachlight-policy.json` | `--policy`, `--fail-on-ai high`, `--fail-on-secrets` |
| Pull-request check | **Automate → Check every pull request** | `--baseline base.json --pr-comment comment.md` |
| VEX | **Download** menu; **Mark not affected** on selected findings | `--vex`, `--openvex` |
| Secret scanning | **Investigate → Secrets** | included in every scan |
| Alerts | **Automate → Alerts** | `recheck --notify` |

**Pull requests** work for direct dependencies of github.com repositories declared in `requirements*.txt`,
`package.json` or `pom.xml`. They need a token with contents and pull-request write access, typed in the dialog (not
stored) or set as `REACHLIGHT_GITHUB_TOKEN`. No repository code runs; for npm the lockfile is regenerated with
`--ignore-scripts`. Let the pull request's CI run the tests.

**The pull-request workflow** ([docs/github-actions-pr.yml](docs/github-actions-pr.yml)) judges only what the change
adds, and takes the checker and the rules from the base branch.

**VEX** says `not_affected` only where a person recorded it, with a justification and an expiry. Automated reachability
results are exported as under investigation.

**Secret scanning** looks at the current files, not Git history, using patterns, so it misses some and can flag
placeholders. Values are never stored.

**Alerts** are configured with environment variables before the server starts: `REACHLIGHT_SLACK_WEBHOOK`,
`REACHLIGHT_TEAMS_WEBHOOK`, or `REACHLIGHT_SMTP_HOST`, `_SMTP_PORT`, `_SMTP_USER`, `_SMTP_PASSWORD`,
`REACHLIGHT_ALERT_FROM` and `_ALERT_TO`. `REACHLIGHT_URL` adds a link. They are sent for changes found by a re-check
and for new "Act now" findings.

## Monitoring

- **Check again**: re-check a finished scan against current data with the button, automatically every 24 h while the server runs
  (`REACHLIGHT_MONITOR_HOURS=0` turns it off), or `python reachlight.py recheck report.json --alerts alerts.json --fail-on-alert`.
  Alerts cover new vulnerabilities, new KEV entries and EPSS jumps.
- **Dependency-Track:** set `DTRACK_URL` and `DTRACK_API_KEY` to upload SBOMs (CLI: add `--dtrack`).

## Settings

All are optional environment variables, read when the server or command starts.

| Variable | Purpose |
|---|---|
| `ANTHROPIC_API_KEY` | Credentials for the AI agent |
| `SBOM_AI_MODEL` | Model the agent uses (default `claude-opus-5-5`) |
| `NVD_API_KEY` | Faster NVD lookups and a higher component limit |
| `SBOM_DATA_DIR` | Where scans, caches and overrides are stored (default `data/`) |
| `REACHLIGHT_MONITOR_HOURS` | Automatic re-check interval (default 24, `0` off) |
| `DTRACK_URL`, `DTRACK_API_KEY` | Upload SBOMs to Dependency-Track |
| `REACHLIGHT_GITHUB_TOKEN` | Token for upgrade pull requests, instead of typing it each time |
| `REACHLIGHT_SLACK_WEBHOOK`, `REACHLIGHT_TEAMS_WEBHOOK` | Alert channels |
| `REACHLIGHT_SMTP_HOST`, `_PORT`, `_USER`, `_PASSWORD` | Mail server for email alerts |
| `REACHLIGHT_ALERT_FROM`, `REACHLIGHT_ALERT_TO` | Email alert sender and recipients |
| `REACHLIGHT_URL` | Address of your server, linked from alerts |

## Limits

- Reachability is heuristic outside Python and Go: dynamic imports, reflection and dependency injection can hide use.
  It is least precise for PHP, Java, .NET, Ruby, Swift and Elixir.
- Without lockfiles or build tools you get direct dependencies only; unpinned versions aren't matched to CVEs.
- Go and Rust binaries inside container images aren't decoded; scan their source.
- Licences deps.dev can't resolve (including Pub, Swift and Hex) show as `unverified`; **Strict OSS** drops them.
- Not covered: CocoaPods, Carthage, sbt, Bazel, Terraform, Helm and GitHub Actions.

## Development

<details>
<summary><b>Project layout</b></summary>

```
app.py            web app            sbomapp/parsers.py       lockfiles and manifests
reachlight.py     CLI                sbomapp/artifacts.py     binaries and C/C++
benchmark.py      tool comparison    sbomapp/container.py     images
docs/             CI, benchmarks     sbomapp/resolvers.py     build tools
data/             local scan data    sbomapp/vulns.py, nvd.py vulnerability data
                                     sbomapp/reachability.py, callgraph.py, ai_agent.py
                                     sbomapp/overrides.py, policy.py
                                     sbomapp/cyclonedx.py, exports.py
                                     sbomapp/server.py, static/   API and UI
                                     sbomapp/monitor.py, changes.py
tests/            unit tests         sbomapp/aibom.py, secrets.py, vex.py
.github/          CI and Dependabot  sbomapp/gate.py, fixpr.py, notify.py
                                     sbomapp/portfolio.py, ask.py
```
</details>

**Benchmark:** `python benchmark.py <folder> --docker` compares Reachlight with OSV-Scanner and Trivy. In the
[run of 12 December 2026](docs/benchmark-results.md) (four repositories, NVD off) it matched OSV-Scanner on all 367
vulnerabilities.

**Tests:** `python -m unittest discover -s tests`

**Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) explains the pull-request checks. Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
