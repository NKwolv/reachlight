# Reachlight

*Find the vulnerabilities your code can actually reach.*

Reachlight scans a GitHub repository, a local checkout or a container image. It produces an **open-source-only
CycloneDX 1.6 (and SPDX 2.3) SBOM** with CVE details, **EPSS** exploit-probability scoring, **CISA KEV** status,
**reachability analysis** and supply-chain checks. Use it as a local web app or as a CLI with policy gates in CI.
An optional **Claude agent** reads the code to confirm whether each high-risk vulnerability is actually reachable.

```powershell
python app.py                                  # web UI at http://localhost:8765
```
```powershell
python reachlight.py scan . --policy reachlight-policy.json --sarif reachlight.sarif   # CI
```

**Before you scan private code or turn on the AI agent, read [SECURITY.md](SECURITY.md).** It covers token handling, what data leaves your machine, and how to treat the SBOMs this tool produces.

You need Python 3.11+ and git. The core uses only the standard library. For the AI agent, also run `pip install anthropic` (see below).

## What a scan does

| Stage | What happens | Source |
|---|---|---|
| Clone | Shallow fetch of one commit (branch, tag or SHA). Private repos: the token is sent as a host-scoped header and never written to disk. Files whose names this OS can't hold (e.g. a folder ending in a space on Windows) are skipped and listed under **Sources → Warnings** instead of failing the scan | git |
| Discover | Parses lockfiles first (exact versions + dependency graph), manifests as fallback. Optionally asks the project's build tools for the exact resolved tree (see below) | See **Supported files** |
| OSS-only filter | Drops first-party code (workspaces, path deps, sibling modules), non-registry sources (git/url/file), non-OSS licences (SSPL, BUSL, Elastic, proprietary…), and dev-only deps unless you opt in. Everything dropped is listed with a reason under **Excluded** | deps.dev, lockfile licence fields |
| CVEs | Batch query, then full advisories. GHSA/PYSEC/CVE twins are merged into one finding. CVSS v3 base score is computed from the vector; fixed versions and the nearest upgrade are worked out | OSV.dev |
| Exploitability | EPSS score + percentile per CVE; CISA Known Exploited Vulnerabilities | FIRST EPSS, CISA KEV |
| Reachability | See below | your code |
| AI agent (optional) | Claude investigates the top-N riskiest findings with read-only repo tools | Anthropic API |
| Output | CycloneDX 1.6 JSON (validated against the official schema) + a JSON report for the UI | |

### Reachability

1. **Import**: is the package imported by first-party code? The scanner maps package names to import names per ecosystem (e.g. `pyyaml` → `yaml`, `@scope/pkg`, Go module prefixes, Maven groupId → Java packages).
2. **Graph**: for a transitive package, it follows the lockfile dependency graph from imported direct dependencies, so you get a chain such as `express → body-parser → qs`.
3. **Symbol**: are the vulnerable functions referenced? It uses the structured symbols in OSV (rich for the Go vuln DB) and falls back to APIs named in the advisory text. It reports `file:line` evidence.
4. **Call resolution**:
   - **Python**: first-party files are parsed with `ast`, and every call is resolved through the file's imports and aliases (`from yaml import load as L; L(x)` → `yaml.load`). A vulnerable symbol counts only when it's actually called. Regex matches the parser can't confirm are downgraded (method `python-ast`).
   - **Go**: if `govulncheck` is installed, its official call-graph verdicts are used. A called vulnerable function becomes `reachable`, with the call stack as evidence. A vulnerable module whose vulnerable functions are never called becomes `not_reachable` (method `govulncheck`).
   - **Other languages**: the import/symbol heuristics apply, and the AI agent can be used.

Verdicts: `reachable`, `imported`, `transitive`, `not_imported`, `not_reachable` and `unknown`. Each verdict has a confidence level and a reason. Usage only in tests, examples or scripts is flagged as **tests only**.
In CycloneDX, `reachable` maps to `analysis.state = exploitable` and `not_reachable` maps to `not_affected / code_not_reachable`. Everything else is `in_triage`, and the reason goes in `analysis.detail`.

### AI reachability agent (optional)

For the highest-risk findings that static analysis can't settle (`imported`, `transitive`, `unknown` or `reachable`), Claude (`claude-opus-5-5`) receives
the advisory plus the static result. It then works through the cloned repo with `list_dir`, `find_files`, `grep` and `read_file`. These tools are read-only and can't leave the repo.
It traces call paths and returns a structured verdict through a strict `submit_verdict` tool: verdict, confidence, summary, call path with
file:line, whether the path is production code, and mitigations. A verdict with medium or high confidence overrides the static state. The UI shows
both, plus the agent's token usage. Advisory text and repo contents are treated as untrusted data in the prompt.

Setup:

```powershell
pip install anthropic
```
```powershell
ant auth login   # or set ANTHROPIC_API_KEY
```

If Claude Code warns that its own `/login` is expiring or has ended, run `/login` first. Otherwise Claude Code may switch to this sign-in without asking, which sends the conversation so far to the Console organization and bills it there.

Every analysed finding is a multi-turn agent run and costs API tokens. Cap it with **Max findings** and **Effort** in the form.
Refusal fallback is on (`fallbacks: "default"`), so a safety-classifier decline is retried on a fallback model. If the chain still declines, the finding is marked `inconclusive`.
Set `SBOM_AI_MODEL` to use a different model.

### Risk score and EPSS calculations

* **Risk (0–100)** = (0.45 × CVSS/10 + 0.55 × EPSS percentile) × reachability factor × 100.
  The factors are: reachable 1.0, imported 0.8, unknown 0.7, transitive 0.6, not imported 0.3 and not reachable 0.15. Tests-only usage halves the score.
  A KEV entry is floored at 90 when live and at 55 otherwise. Priorities: P1 ≥ 70, P2 ≥ 45, P3 ≥ 20, otherwise P4.
* **Component and repository exploit probability** = 1 − ∏(1 − EPSSᵢ). This is the chance that at least one of the vulnerabilities is exploited within 30 days, assuming they are independent.
  The UI shows it for all vulnerabilities and for those on live code paths only.

### CycloneDX properties (namespace `reachlight:`)

Components carry `ecosystem`, `dependency` (direct/transitive), `license:class`, `reachability`, `reachability:via`, `epss:aggregate` and `manifest`.
Vulnerabilities carry `epss:score`, `epss:percentile`, `epss:date`, `cisa-kev*`, `reachability*`, `risk:score` and `risk:priority`, plus the standard
`ratings` (CVSS), `cwes`, `affects`, `recommendation`, `advisories` and `analysis`.

## Container images

Scan an image with `--image nginx:1.25` (CLI) or the **Container image** tab (UI). No Docker is needed: Reachlight
talks to the registry directly. It supports Docker Hub, GHCR, Quay and other OCI v2 registries, anonymously or with a token from `--token-env`.
It streams each layer once and extracts only the files that identify software, applying layer whiteouts.

| What | How | CVEs from |
|---|---|---|
| OS packages | dpkg (Debian, Ubuntu, distroless), apk (Alpine, Wolfi, Chainguard), rpm sqlite db (Rocky, Alma, Fedora…) | OSV distro advisories (DSA/DLA, Alpine secdb, …), with severity borrowed from the linked CVE |
| Python / npm / Ruby / .NET | `*.dist-info`, `node_modules/*/package.json`, gem specifications, `*.deps.json` | OSV |
| Java | `.jar` / `.war` inside the image | OSV (Maven) |
| App sources | Lockfiles shipped in the image | OSV |

Fixed versions for OS packages use dpkg version ordering, and only the image's own release is considered.
Multi-arch images default to linux/amd64. Layers compressed with zstd, and legacy BerkeleyDB rpm databases, are reported as warnings.

## Supply-chain checks

- **Malicious packages**: OSV includes the OpenSSF Malicious Packages feed (`MAL-*`). A match is always **P1**, risk 100, labelled MALICIOUS.
- **Install scripts**: npm packages that run `preinstall`/`install`/`postinstall` scripts are flagged.
- **Possible typosquats**: names one edit away from a very popular npm/PyPI/RubyGems/crates package (`expresss`, `reqeusts`) are flagged. This is a hint for review, not a verdict.

## CLI and CI

```powershell
python reachlight.py scan .                                     # current checkout
```
```powershell
python reachlight.py scan https://github.com/org/repo --ref v2.1 # clone and scan
```
```powershell
python reachlight.py scan --image ghcr.io/org/app:1.4 --token-env GHCR_TOKEN
```
```powershell
python reachlight.py scan . --sbom sbom.cdx.json --spdx sbom.spdx.json --sarif reachlight.sarif --report report.json --policy reachlight-policy.json
```
```powershell
python reachlight.py policy-template
```

Exit codes: `0` passed, `1` policy failed, `2` error. Use `--no-fail` for report-only runs, or `--fail-on P1,P2` to
override the priorities. The Markdown summary is appended to `$GITHUB_STEP_SUMMARY` automatically.
`docs/github-actions.yml` is a ready-to-use workflow: it runs on pull requests, on pushes and nightly, uploads SARIF to GitHub code scanning, and keeps the SBOMs.

**Policy** (`reachlight-policy.json`):
- Fail on chosen priorities, on KEV entries (any, or only on live paths), on malicious packages, on reachable findings at or above a severity, on a minimum risk score, or on EPSS on live paths.
- Optionally also fail on non-OSS licences and on typosquats.
- **Exceptions**: each one names an advisory and/or package, gives a reason, and can have an **expiry date**. An expired exception stops applying automatically.

## Monitoring and Dependency-Track

- **Re-check** a finished scan against today's OSV, EPSS and KEV data, with no new clone: use the **Re-check now** button,
  the server's automatic re-check (every 24 h; `REACHLIGHT_MONITOR_HOURS=0` turns it off), or
  `python reachlight.py recheck report.json --alerts alerts.json --fail-on-alert`.
  Alerts cover **new vulnerabilities**, findings **newly added to CISA KEV**, and **EPSS jumps** (+0.10, or crossing the 90th percentile).
- **Dependency-Track**: set `DTRACK_URL` and `DTRACK_API_KEY`. Every web scan, and CLI scans with `--dtrack`, upload the CycloneDX SBOM to an auto-created project for portfolio tracking.

## Benchmark

`python benchmark.py <folder> [<folder>…] --out benchmark.md` scans the same folders with Reachlight and with any of
**OSV-Scanner**, **Trivy** and **Grype** found on PATH. For each tool pair it reports the packages and vulnerabilities both found and
those only one found, matching vulnerabilities through their aliases. It doesn't treat any tool as ground truth: read the
"only in" lists to see who is right. Install at least one comparison tool first, or use `--docker`. That runs the pinned images
`ghcr.io/google/osv-scanner:v2.7.1` and `aquasec/trivy:0.77.0` with the folder mounted read-only, which is useful where
Windows Smart App Control blocks the unsigned binaries. The latest results are in [docs/benchmark-results.md](docs/benchmark-results.md):
Reachlight matched OSV-Scanner on 367/367 vulnerabilities across four repos.

## Supported files

| Ecosystem | Lockfiles (exact versions, dependency tree) | Manifests (direct deps / fallback) |
|---|---|---|
| npm / Node | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` (classic and Berry), `pnpm-lock.yaml` (v5–v9, with tree), `bun.lock` | `package.json` |
| Python | `poetry.lock`, `uv.lock`, `Pipfile.lock` | `requirements*.txt` / `.in`, `pyproject.toml`, `setup.cfg`, `setup.py` (literal `install_requires` only; never executed), `Pipfile` |
| Go | — | `go.mod` (direct and indirect modules, exact versions) |
| Rust | `Cargo.lock` | `Cargo.toml` |
| Ruby | `Gemfile.lock`, `gems.locked` | `Gemfile`, `gems.rb` |
| PHP | `composer.lock` | `composer.json` |
| Java / Kotlin | `gradle.lockfile` | `pom.xml`, `build.gradle(.kts)`, `*.versions.toml` |
| .NET | `packages.lock.json` | `*.csproj` / `*.fsproj` / `*.vbproj`, `packages.config`, `Directory.Packages.props` |
| Dart / Flutter | `pubspec.lock` | `pubspec.yaml` |
| Swift (SwiftPM) | `Package.resolved` (v1–v3) | `Package.swift` |
| Elixir | `mix.lock` (with tree) | `mix.exs` |

### C/C++ and binaries

| Source | How it's identified | Vulnerabilities from | Confidence |
|---|---|---|---|
| Git submodules | `.gitmodules` + the pinned commit; tag looked up with `git ls-remote` | OSV, by commit | Exact |
| CMake `FetchContent_Declare`, `ExternalProject_Add`, `CPMAddPackage` | Repo + `GIT_TAG` / commit / GitHub archive URL, tag resolved to a commit | OSV, by commit | Exact (tags) |
| Conan (`conan.lock`, `conanfile.txt`, `conanfile.py`) | Package reference | OSV via the upstream commit for known libraries, otherwise NVD | High |
| vcpkg (`vcpkg.json`) | Overrides, or the `builtin-baseline` resolved from microsoft/vcpkg | As Conan | High with baseline |
| Vendored source (`third_party/`, `vendor/`, `external/`, `deps/`, `extern/`, `contrib/`, …) | File hashes matched against OSV's index of upstream releases; version headers of ~30 well-known libraries as fallback | OSV by commit, NVD fallback | Shown as % of files matched |
| `.jar` / `.war` / `.ear` / `.aar` | `pom.properties` inside (also shaded libraries and nested jars in `WEB-INF/lib`, `BOOT-INF/lib`), else SHA-1 on Maven Central, else `MANIFEST.MF` / file name | OSV (Maven) | Exact → low |
| `.nupkg` | `.nuspec` inside | OSV (NuGet) | Exact |
| .NET `.dll` / `.exe` | Assembly version resource → package id + version checked on nuget.org | OSV (NuGet) | Medium |
| Native `.dll` / `.exe` / `.so` / `.dylib` / `.a` / `.lib` | Version strings of well-known libraries inside the binary (OpenSSL, zlib, curl, libpng, expat…), file name, version resource | OSV via upstream commit, else NVD by CPE | Medium → low |

Well-known C/C++ libraries (zlib, OpenSSL, curl, SQLite, libpng, libxml2, expat, libjpeg-turbo, zstd, lz4, Mbed TLS, libuv,
FreeType, PCRE2, libwebp, libtiff, protobuf, Boost, libarchive, xz, bzip2, libssh2, nghttp2, c-ares, libevent, Lua,
nlohmann/json, fmt, spdlog) are mapped to their upstream repo, tags, NVD CPE, licence and public headers in
`sbomapp/knownlibs.py`. Add entries there to teach the scanner more libraries.

How vulnerabilities are matched for these:
- **By commit (OSV)**: exact for submodules, FetchContent and vendored copies. Where OSV lists the affected tags,
  a finding is kept only if the dependency's tag is on that list, which removes release-branch false matches.
- **NVD fallback**: by CPE (`cpeName`, which evaluates version ranges). A CVE is kept only if this product is itself
  marked vulnerable, not just the platform it runs on. Binaries with no known CPE get a keyword-matched CPE,
  flagged as low confidence. Set `NVD_API_KEY` for faster lookups; without it, NVD allows about 5 requests per 30 s and the scanner checks at most 25 components.
- **Reachability**: from `#include` lines in your own C/C++ code (vendored and submodule folders don't count as your
  code). For Java and .NET binaries, the usual import analysis applies.

SBOM entries for these components carry `hashes`, `cpe`, a VCS `externalReference`, and CycloneDX 1.6
`evidence.identity` (technique + confidence) and `evidence.occurrences` (file location).

Not covered: CocoaPods/Carthage, sbt, Bazel/Meson wraps, container images and OS packages, Terraform/Helm and
GitHub Actions. Binaries without any version information are listed as excluded ("not identified").
Bun's binary `bun.lockb` produces a warning asking for the text `bun.lock`.

### Build-tool resolution (opt-in)

Tick **Resolve full trees with build tools** to get exact, complete trees where manifests can't provide them.
Each tool is used only if it's already installed on PATH. Repo wrapper scripts (`mvnw`, `gradlew`) are never run.

| Tool | Command | Runs repo code? |
|---|---|---|
| Go | `go list -m -json all` + `go mod graph` (`GOTOOLCHAIN=local`) | No (reads module metadata) |
| Maven | `mvn dependency:tree` (maven-dependency-plugin 3.8.1) | **Yes**: build extensions and plugins in the POM run |
| Gradle | `gradle ossSbomDeps` via an init script (runtime + test runtime classpaths) | **Yes**: `build.gradle(.kts)` is code |
| .NET | `dotnet restore`, then `obj/project.assets.json` | **Yes**: MSBuild targets and imports from the repo run |

The resolved tree replaces the manifest entries for that project. If a tool fails, the scan logs a warning and
keeps the manifest results. **Only enable this for repositories you trust** (see SECURITY.md).

## Layout

```
app.py                  web UI entry point (python app.py [--port N] [--host H] [--no-browser])
reachlight.py           CLI: scan / recheck / policy-template / serve
benchmark.py            comparison with osv-scanner, trivy, grype
docs/github-actions.yml example CI workflow
sbomapp/clone.py        shallow clone, token handling
sbomapp/parsers.py      lockfile/manifest parsers, first-party + non-registry exclusion
sbomapp/resolvers.py    opt-in build-tool resolution (go, mvn, gradle, dotnet)
sbomapp/artifacts.py    binaries (.jar/.nupkg/.dll/.so), submodules, CMake, Conan, vcpkg, vendored C/C++
sbomapp/knownlibs.py    well-known C/C++ libraries: repo, tags, CPE, headers, version markers
sbomapp/nvd.py          NVD CPE lookup for components OSV can't cover
sbomapp/container.py    registry pull, layer extraction, dpkg/apk/rpm + installed language packages
sbomapp/callgraph.py    Python AST call resolution, govulncheck integration
sbomapp/supplychain.py  malicious packages, install scripts, typosquats
sbomapp/policy.py       CI policy gates and expiring exceptions
sbomapp/exports.py      SPDX 2.3, SARIF 2.1.0, Markdown summary
sbomapp/monitor.py      re-checks, alerts, Dependency-Track upload
sbomapp/licenses.py     deps.dev lookup, SPDX/OSS classification
sbomapp/vulns.py        OSV, CVSS, KEV, EPSS
sbomapp/reachability.py import / graph / symbol analysis
sbomapp/ai_agent.py     Claude agent loop and sandboxed repo tools
sbomapp/cyclonedx.py    CycloneDX 1.6 builder
sbomapp/pipeline.py     orchestration + risk scoring
sbomapp/server.py       HTTP API (127.0.0.1 only, Host-header checked) + static UI
data/                   scan results and API cache (created on first run)
```

## Limitations

* Reachability is call-resolved for Python (AST) and Go (govulncheck, when installed). Elsewhere it is heuristic: dynamic imports, reflection and DI containers can hide usage. Use the confidence level and the evidence, or the AI agent, for decisions.
* Container scanning covers dpkg, apk and sqlite rpm databases. Go and Rust binaries inside images aren't decoded yet; scan their source repository instead.
* Monitoring re-checks only while the web server is running, or when you run `reachlight.py recheck` (for example nightly in CI).
* Without a lockfile or build-tool resolution, manifests give direct dependencies only. Unpinned entries go into the SBOM without a version and aren't matched to CVEs.
* Import-name mapping for reachability is weakest for PHP, Java, .NET, Ruby, Swift and Elixir, so `not_imported` there has low confidence.
* deps.dev doesn't cover Pub, Swift or Hex, so their licences show as `unverified`.
* Licences that deps.dev can't resolve are marked `unverified`. Enable **Strict OSS** to drop them.
