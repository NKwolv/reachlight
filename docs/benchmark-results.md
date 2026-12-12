# Benchmark results (2026-12-12)

Reachlight 1.0.0 vs **OSV-Scanner v2.7.1** and **Trivy v0.77.0** (pinned containers), on four public deliberately-vulnerable
or real-world repos, dev dependencies included, NVD off.

| Repo | Ecosystem | Vulns: Reachlight ∩ OSV-Scanner | only Reachlight | only OSV-Scanner | Vulns ∩ Trivy | only Reachlight | only Trivy |
|---|---|---|---|---|---|---|---|
| we45/Vulnerable-Flask-App | PyPI | 90 | 0 | 0 | 84 | 6 | 0 |
| OWASP/NodeGoat | npm | 219 | 0 | 0 | 218 | 1 | 11 |
| 0c34/govwa | Go | 5 | 0 | 0 | 5 | 0 | 5 |
| phoenixframework/phoenix_live_dashboard | Hex + npm | 53 | 0 | 0 | 36 | 17 | 0 |

**Reading the differences**
- **Reachlight = OSV-Scanner on every repo** (same OSV data; Reachlight adds EPSS/KEV/reachability on top).
- *Only Trivy, NodeGoat (11)*: all `NSWG-ECO-*` IDs from the retired Node Security WG database, which OSV doesn't carry.
- *Only Trivy, govwa (5)*: `golang.org/x/text`, present in `go.sum` only as a `/go.mod` hash (used for version selection,
  not compiled). OSV-Scanner and Reachlight both leave it out; Trivy also lists test-only modules and the project itself.
- *Only Reachlight vs Trivy (Flask 6, Phoenix 17, NodeGoat 1)*: all confirmed by OSV-Scanner; Trivy's database lacks
  them (NodeGoat's one is the `fsevents` malware advisory GHSA-xv2f-5jw4-v95m).
- *Package counts vs OSV-Scanner* aren't comparable: its JSON lists only packages that have vulnerabilities.
- `jshint@2.9.7` (NodeGoat) is excluded by Reachlight on purpose: it is licensed `MIT AND JSON`, and the JSON licence is not open source.

**Gap found and fixed by this run:** Go modules declaring `go < 1.17` omit indirect dependencies from `go.mod`;
Reachlight now adds `go.sum` modules that have a full code hash (govwa: 4 → 19 modules, +2 CVEs in `golang.org/x/sys`).

---

# Reachlight benchmark

Compared with: osv-scanner, trivy (pinned containers: ghcr.io/google/osv-scanner:v2.7.1, aquasec/trivy:0.77.0)

## Vulnerable-Flask-App

| Tool | Packages | Vulnerabilities |
|---|---|---|
| reachlight | 28 | 90 |
| osv-scanner | 15 | 90 |
| trivy | 28 | 85 |

### Reachlight vs osv-scanner

- Packages: both 13, only Reachlight 15, only osv-scanner 2
- Vulnerabilities: both 90, only Reachlight 0, only osv-scanner 0

<details><summary>Packages only osv-scanner found (2)</summary>

PyPI:idna@2.5.0, PyPI:pyyaml@3.12.0

</details>

### Reachlight vs trivy

- Packages: both 28, only Reachlight 0, only trivy 0
- Vulnerabilities: both 84, only Reachlight 6, only trivy 0

<details><summary>Vulnerabilities only Reachlight reported (6)</summary>

certifi:CVE-2024-39689, pyjwt:CVE-2025-45768, pyjwt:CVE-2026-48522, pyjwt:CVE-2026-48524, werkzeug:CVE-2022-29361, werkzeug:CVE-2023-46136

</details>

## NodeGoat

| Tool | Packages | Vulnerabilities |
|---|---|---|
| reachlight | 1090 | 219 |
| osv-scanner | 138 | 219 |
| trivy | 1091 | 231 |

### Reachlight vs osv-scanner

- Packages: both 138, only Reachlight 952, only osv-scanner 0
- Vulnerabilities: both 219, only Reachlight 0, only osv-scanner 0

### Reachlight vs trivy

- Packages: both 1090, only Reachlight 0, only trivy 1
- Vulnerabilities: both 218, only Reachlight 1, only trivy 11

<details><summary>Packages only trivy found (1)</summary>

npm:jshint@2.9.7

</details>

<details><summary>Vulnerabilities only trivy reported (11)</summary>

brace-expansion:NSWG-ECO-338, handlebars:NSWG-ECO-519, is-my-json-valid:NSWG-ECO-375, marked:NSWG-ECO-101, minimatch:NSWG-ECO-118, qs:NSWG-ECO-28, request:NSWG-ECO-309, sshpk:NSWG-ECO-401, stringstream:NSWG-ECO-422, tunnel-agent:NSWG-ECO-393, utile:NSWG-ECO-445

</details>

<details><summary>Vulnerabilities only Reachlight reported (1)</summary>

fsevents:GHSA-xv2f-5jw4-v95m

</details>

## govwa

| Tool | Packages | Vulnerabilities |
|---|---|---|
| reachlight | 19 | 5 |
| osv-scanner | 2 | 5 |
| trivy | 29 | 10 |

### Reachlight vs osv-scanner

- Packages: both 2, only Reachlight 17, only osv-scanner 0
- Vulnerabilities: both 5, only Reachlight 0, only osv-scanner 0

### Reachlight vs trivy

- Packages: both 19, only Reachlight 0, only trivy 10
- Vulnerabilities: both 5, only Reachlight 0, only trivy 5

<details><summary>Packages only trivy found (10)</summary>

Go:github.com/davecgh/go-spew@1.1.1, Go:github.com/go-playground/assert/v2@2.0.1, Go:github.com/google/gofuzz@1.0.0, Go:github.com/govwa@, Go:github.com/pmezard/go-difflib@1.0.0, Go:github.com/stretchr/objx@0.1.0, Go:github.com/stretchr/testify@1.4.0, Go:golang.org/x/text@0.3.2, Go:golang.org/x/tools@0.0.0-20180917221912-90fa682c2a6e, Go:gopkg.in/check.v1@0.0.0-20161208181325-20d25e280405

</details>

<details><summary>Vulnerabilities only trivy reported (5)</summary>

golang.org/x/text:CVE-2020-14040, golang.org/x/text:CVE-2021-38561, golang.org/x/text:CVE-2022-32149, golang.org/x/text:CVE-2026-56851, golang.org/x/text:CVE-2026-56852

</details>

## phoenix_live_dashboard

| Tool | Packages | Vulnerabilities |
|---|---|---|
| reachlight | 488 | 53 |
| osv-scanner | 27 | 53 |
| trivy | 488 | 36 |

### Reachlight vs osv-scanner

- Packages: both 27, only Reachlight 461, only osv-scanner 0
- Vulnerabilities: both 53, only Reachlight 0, only osv-scanner 0

### Reachlight vs trivy

- Packages: both 488, only Reachlight 0, only trivy 0
- Vulnerabilities: both 36, only Reachlight 17, only trivy 0

<details><summary>Vulnerabilities only Reachlight reported (17)</summary>

cowboy:CVE-2026-115701, cowlib:CVE-2026-113431, cowlib:CVE-2026-43966, cowlib:CVE-2026-43969, cowlib:CVE-2026-43971, db_connection:CVE-2026-133555, decimal:CVE-2026-97853, ecto:CVE-2026-118391, lazy_html:CVE-2026-92106, phoenix:CVE-2026-121807, phoenix:CVE-2026-128361, phoenix:CVE-2026-129344, phoenix_html:CVE-2026-117645, phoenix_live_view:CVE-2026-126334, phoenix_live_view:CVE-2026-144442, plug:CVE-2026-120287, plug_crypto:CVE-2026-105963

</details>
