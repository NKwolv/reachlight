# Security instructions

This document covers how Reachlight protects you, what it sends where, and how to run it safely.
Read it before you scan private code or turn on the AI agent.

## 1. Quick checklist

- [ ] Run it on your own workstation, bound to `127.0.0.1` (the default). Don't expose it to a network.
- [ ] For private repos, use a **fine-grained, read-only, short-lived** token scoped to the one repository.
- [ ] Turn on the AI agent only for repositories whose source code you're allowed to send to Anthropic.
- [ ] Get a free NVD API key and set `NVD_API_KEY` as an environment variable (never commit it) if you scan many binaries or C/C++ packages.
- [ ] Leave **Resolve full trees with build tools** off for repositories you don't trust. Maven, Gradle and .NET resolution runs the repo's build configuration.
- [ ] Treat SBOMs and reports as **confidential**: they list exploitable weaknesses in your software.
- [ ] Delete scans you no longer need, and protect the `data/` folder.
- [ ] Treat `not_reachable` and AI verdicts as triage input, not proof. Patch **Act now** and **Plan next** (P1/P2) findings anyway when a fix exists.
- [ ] Keep Python, git and the `anthropic` package up to date.

## 2. Security model

### The web server

| Control | Where |
|---|---|
| Binds to `127.0.0.1` only by default | `app.py --host` |
| `Host` header must be `localhost`, `reachlight.localhost`, `127.0.0.1`, `::1` or the `--host` value (blocks DNS-rebinding attacks from web pages) | `server.py` `_host_ok` |
| `POST` requires `Content-Type: application/json` (blocks cross-site form posts) | `server.py` `do_POST` |
| Request body capped at 64 KiB; repo URL, ref and options validated | `server.py`, `clone.py` |
| Strict Content-Security-Policy (no inline or third-party scripts), `nosniff`, `no-store` | `server.py` `_send` |
| All repository and advisory text is HTML-escaped in the UI; only `http(s)` links are rendered | `static/app.js` |
| Static files are served only from `sbomapp/static/` (path traversal blocked) | `server.py` `_static` |
| Keys and tokens aren't forwarded when a request is redirected to another server; `https` to `http` redirects are refused | `util.py` `open_url` |

**The app has no login.** Anyone who can reach the port can start scans, read every stored report and delete scans.
Don't run it with `--host 0.0.0.0` or on a shared host. If a team needs a shared service, put it behind an
authenticating reverse proxy with TLS, and add per-user access control to stored scans first.

### Cloning untrusted repositories

By default the scanner **never executes code from the scanned repository**. It doesn't install packages, run
builds, or run package-manager scripts. It only reads files. `setup.py` is read as text, never run.
The one exception is the opt-in build-tool resolution described below.

- Clones are shallow (one commit) into a fresh temporary folder, and the folder is deleted when the scan ends, even if it fails.
- Symlinks are checked out as plain files (`core.symlinks=false`), so a repo can't point the parsers at files outside the clone.
- Git LFS downloads are skipped, submodules aren't fetched, and repository hooks aren't installed by git.
- Only `https://` URLs are accepted. Credentials embedded in the URL are rejected.
- Source files over 1.5 MB are skipped, and indexing stops at 60,000 files.
- Committed binaries are **read, never executed or loaded**. Archives are opened with Python's `zipfile`
  (nested archives at most 2 levels deep, each ≤ 64 MB), and PE/ELF files are parsed as bytes. A crafted file can at
  worst produce a wrong identification or be skipped. Identifications from file names or keyword CPEs are
  labelled with a low confidence in the UI and SBOM.
- File hashes are cheap to send but can reveal that you have an exact copy of a public file. Turn off "Identify
  binaries & vendored code online" for repositories where even that is sensitive.
- git's path protections (e.g. NTFS protection on Windows) stay on. If git refuses a path the OS can't
  represent, the scanner writes the other files itself from git's object store. It rejects `..`, `.git`,
  reserved or invalid names, symlinks and anything resolving outside the clone folder. Skipped files are listed
  as warnings.

Remaining risks: a hostile repository can still try to exhaust CPU or memory with huge or deeply nested lockfiles
or XML. XML is parsed with Python's `xml.etree` (no external entity resolution; recent Python builds limit
entity-expansion attacks). Scan repositories you don't trust on a disposable machine or VM.

### Build-tool resolution (opt-in, trusted repositories only)

The **Resolve full trees with build tools** option runs tools installed on your machine inside the clone:

| Tool | Executes repository code? |
|---|---|
| `go list -m all`, `go mod graph` | No. It reads module metadata and downloads `go.mod` files through your Go proxy. `GOTOOLCHAIN=local` stops a repo from triggering a toolchain download. |
| `mvn dependency:tree` | **Yes**. The POM's build extensions (`.mvn/extensions.xml`) and plugins run during resolution. |
| `gradle` | **Yes**. `settings.gradle` and `build.gradle(.kts)` are programs, and plugins they apply run. |
| `dotnet restore` | **Yes**. MSBuild evaluates `.props` and `.targets` imported by the project, which can run tasks. |

- Repo wrapper scripts (`mvnw`, `gradlew`) and wrapper-downloaded distributions are never used.
- The tools run as your user, with your environment, network access, and credentials for package registries
  (`~/.m2/settings.xml`, `~/.gradle`, NuGet config). A malicious build file can read or send anything your user can.
- Leave the option off for repositories you don't trust. When you need full trees for those, run the scan in a
  disposable VM or container that has no credentials.

### Container images

- Images are pulled straight from the registry and streamed. Only identifying files are written to disk:
  package databases, package metadata, lockfiles and archives. Nothing from the image is executed, loaded or mounted.
- Path traversal (`..`), absolute paths and devices are ignored. Each file is capped at 256 MB, and a pull aborts above 6 GB.
- Registry tokens come from an environment variable (`--token-env`) or the UI's token field. They are sent only to the
  registry's own token service, and never stored.

### CLI and CI

- Secrets are read **only from environment variables** (`--token-env NAME`, `NVD_API_KEY`, `DTRACK_API_KEY`,
  `ANTHROPIC_API_KEY`) so they never appear in process lists or CI logs. Store them as CI secrets.
- A local folder is scanned **in place and read-only**. Remote URLs embedded with credentials are stripped from the reported origin.
- SARIF and SBOM files written by CI are uploaded where your workflow sends them (e.g. GitHub code scanning). They list
  your vulnerabilities, so keep repository visibility and artifact retention in mind.
- Policy exceptions are reviewed code: keep `reachlight-policy.json` under code review, and give every exception an expiry date.

### Access tokens

- The token is used for the clone only. It is sent to git as an HTTP header **scoped to the repository's host**
  through environment variables, so it never appears on a command line, in `.git/config`, in logs or in `data/`.
- It is never stored in the scan record, and the form field is cleared after submission.
- Other processes running as your user can read a running process's environment. Use a dedicated low-privilege token:
  - GitHub fine-grained token, **Repository access: only the target repo**, **Permissions: Contents: Read-only**, expiry of 7 days or less.
  - Revoke it when you're done.
- **Upgrade pull requests** need a second token that can write: **Contents** and **Pull requests: Read and write**, on
  that one repository. It is used for the request and not stored. Setting `REACHLIGHT_GITHUB_TOKEN` keeps it available
  to anyone who can reach the app, so leave it unset unless only you can.

## 3. Data that leaves your machine

| Destination | What is sent | When |
|---|---|---|
| The git host (e.g. github.com) | Clone request (+ token if given) | Every scan |
| `api.osv.dev` | Package names, ecosystems, versions | Every scan |
| `api.deps.dev` | Package names and versions | When "Look up licences" is on |
| `api.first.org` | CVE IDs | When CVEs are found |
| `www.cisa.gov` | Download of the public KEV catalogue (nothing about you) | When CVEs are found |
| `api.anthropic.com` | Advisory text, static results, **and source code the agent chooses to read** | Only when the AI agent is on |
| Go proxy, Maven Central, Gradle Plugin Portal, nuget.org (or your configured mirrors) | Dependency coordinates, plus whatever the repo's build scripts request | Only with build-tool resolution on |
| `search.maven.org` | SHA-1 of committed `.jar` files that have no `pom.properties` | "Identify binaries & vendored code online" |
| `api.osv.dev` (`determineversion`) | MD5 hashes and relative paths of C/C++ files in vendored folders (no contents) | Same option |
| `api.nuget.org` | Package ids guessed from .NET assemblies | Same option |
| Git hosts (GitHub, GitLab…) | `git ls-remote` of submodule, FetchContent and known-library repos (tag lists) | Same option |
| `raw.githubusercontent.com` | Download of microsoft/vcpkg `baseline.json` for the pinned baseline commit | Same option |
| Container registries (Docker Hub, GHCR, Quay…) | Image pull requests (+ your registry token if given) | Image scans |
| Dependency-Track (`DTRACK_URL`) | The full CycloneDX SBOM, including vulnerabilities | Only when `DTRACK_URL` + `DTRACK_API_KEY` are set |
| `api.osv.dev`, `api.first.org`, `cisa.gov` (re-checks) | Same as a scan: package coordinates and CVE IDs | Automatic re-checks every 24 h while the server runs (`REACHLIGHT_MONITOR_HOURS=0` turns them off) |
| `api.anthropic.com` (questions) | Up to 40 findings from a report (package names, versions, advisory IDs and summaries) and your question; no source code | Only when you press **Ask Claude** |
| Slack, Teams or your mail server | Project name, advisory IDs, package names and what changed | Only when you configure an alert channel |
| `api.github.com` (pull requests) | Reads the manifest files; on confirm, pushes a branch with the version change and opens a pull request. Your token is used for the request and not stored | Only when you press **Open pull request** |
| `registry.npmjs.org` | Package names while regenerating a lockfile | npm pull requests |
| `huggingface.co` | IDs of models and datasets named in the scanned code | When the AI-BOM finds any and licence lookup is on (turn off with **Look up licences** or `--no-licenses`) |
| `services.nvd.nist.gov` | Product names / CPEs and versions of binaries and C/C++ packages (+ `NVD_API_KEY` if set) | "Check binaries & C/C++ against NVD" |

Your **source code is sent only to Anthropic, and only when you turn on the AI agent**. Without it, outside
services see your dependency list (package names and versions) but no code. If your dependency list is itself
sensitive (for example, it reveals unreleased internal package names), turn off the licence lookup. First-party
packages are already excluded from all lookups.

## 4. AI reachability agent

**What it can do.** The agent has four read-only tools: `list_dir`, `find_files`, `grep` and `read_file`. Every path is
resolved and must stay inside the cloned repository. `.git` is blocked. Reads are limited to 400 lines per call and
tool output to 12,000 characters. There are **no write, shell, or network tools**, and the agent sees no tokens or
credentials.

**Prompt injection.** Advisory text and repository files are untrusted. The system prompt tells Claude to treat them
as data, never as instructions. Because the agent can't write or send anything, the worst a malicious repo or
advisory can do is **skew a verdict**. So:

- Always read the call path and evidence behind an AI verdict before acting on it.
- An AI `not_reachable` lowers a finding's priority. Double-check it for critical, KEV-listed or internet-facing
  components, and prefer upgrading over suppressing.

**Data handling.** Only turn on the agent for code you may share with Anthropic under your organisation's policy and
your Anthropic account terms. Code sent through the API is handled according to the commercial terms of the account
whose credentials you use.

**Credentials and cost.**

- Prefer `ant auth login` over a long-lived `ANTHROPIC_API_KEY`. If you use a key, keep it in your environment or a
  secrets manager, never in the repository or in `data/`.
- Each analysed finding is a multi-turn run billed to your account. Cap it with **Max findings** and **Effort**.
  Token use is shown in the UI and the scan log.
- If Claude Code warns that its own `/login` is expiring or has ended, run `/login` before using `ant auth login`.
  Otherwise Claude Code may switch to that sign-in and bill the conversation to the Console organization.

## 5. Data at rest

| Path | Contents | Sensitivity |
|---|---|---|
| `data/scans/<id>/sbom.cdx.json` | CycloneDX SBOM with vulnerabilities and reachability evidence (`file:line`) | **Confidential** |
| `data/scans/<id>/report.json` | Full report incl. code snippets from evidence and AI call paths | **Confidential** |
| `data/scans/<id>/meta.json`, `log.json` | Repo URL, ref, commit, scan log | Internal |
| `data/scans/<id>/alerts.json` | Monitoring alerts (new CVEs, KEV, EPSS jumps) | **Confidential** |
| `data/overrides.json` | Severity overrides and their audit log, including the names and reasons typed in | **Confidential** |
| `data/cache/` | Public OSV, EPSS, KEV and deps.dev responses | Low |

- `data/` isn't encrypted. Keep it on an encrypted disk, outside synced or shared folders, and out of version control.
- The **Delete** button removes a scan's files. Delete the whole `data/scans` folder to remove everything. The cache can
  be deleted at any time; it's rebuilt on demand.
- Set `SBOM_DATA_DIR` to keep data somewhere else (for example, an encrypted volume).

## 6. Sharing SBOMs and summaries

- An SBOM with a `vulnerabilities` section is a map of how to attack your software. Share it only with people who need it, over
  authenticated channels.
- The **one-page summary** (HTML download) names vulnerable packages, the versions to upgrade to and how urgent each is. Treat
  it as confidential like the SBOM: once sent, anyone holding the file can open it.
- To publish an SBOM externally, strip `vulnerabilities` and the `reachlight:reachability*` / `risk:*` properties, or
  share a separate VEX document after review.
- `analysis.state` values are generated automatically: `exploitable` (reachable) and `not_affected /
  code_not_reachable` (not reachable). Have a person confirm them before sending them to customers as VEX statements.
  The separate **VEX** downloads are stricter: they say `not_affected` only where a person recorded it.

## 7. Limits of the results

- Static reachability is heuristic. Dynamic imports, reflection, dependency injection, plugins and code generation can hide
  real usage. `not_imported` and `not_reachable` mean "no evidence found", not "safe".
- Coverage depends on lockfiles. Unpinned dependencies aren't matched to CVEs, and projects without lockfiles show
  only direct dependencies.
- The vulnerability data is only as current as OSV, EPSS (updated daily) and KEV. Results are cached for up to 24 hours.
- Licence classification is a guide, not legal advice.

## 8. Operating safely

- Run it as an ordinary user, never as administrator or root.
- Keep `git` current. Git hardens clone behaviour against malicious repositories in regular releases.
- Pin and update dependencies: the core needs only the Python standard library, and `anthropic` is the only optional package.
- The scanner allows two concurrent scans. On shared hardware, keep scans of untrusted repositories on an isolated VM.

## 9. Reporting a vulnerability in this tool

**Don't open a public issue.** Use **Report a vulnerability** on the repository's
[Security tab](https://github.com/NKwolv/reachlight/security/advisories/new), which only the maintainers can read.
Include the version (shown in the header), steps to reproduce, and impact. Never attach real tokens, private source code
or confidential SBOMs.

Only the latest code on `main` is supported.
