# Changelog

## 1.0.0 (not yet tagged)

Released under the MIT license.

### Scanning
- SBOMs in CycloneDX 1.6 and SPDX 2.3 for repositories, folders and container images, including C/C++ and binaries.
- Vulnerabilities from OSV and NVD, ranked with EPSS, CISA KEV and reachability, with an optional Claude agent.
- AI-BOM: model files, models and datasets named in code, AI libraries and their risks.
- Secret scanning of the current files.

### Web app
- Portfolio home, plus Summary, Fix, Investigate and Automate views.
- Why a finding is urgent, the dependency path, bulk decisions, saved filters, a guided first check and Ask Claude.
- Severity overrides, accepted risks and "not affected" statements, each with a reason and expiry.

### Automation
- Release rules, a pull-request check for new risks only, VEX export, upgrade pull requests and Slack, Teams or email
  alerts.

### Security
- Keys and tokens are no longer forwarded when a request is redirected to another server.
- A crafted `mix.exs` file can no longer stall a scan.
- CodeQL, gitleaks, Bandit, zizmor and dependency review run on every pull request.
