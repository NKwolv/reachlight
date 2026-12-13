# Contributing

## Set up

Python 3.11+ and git. The app and the tests use only the standard library.

```powershell
python -m unittest discover -s tests
```

```powershell
python app.py
```

## Making a change

`main` is protected: every change goes through a pull request, and these checks must pass before it can merge. That
applies to maintainers too.

| Check | What fails it |
|---|---|
| Analyze (python, javascript-typescript, actions) and CodeQL | A failed analysis, or a new high or critical security alert |
| Secret scan (gitleaks) | Anything that looks like a credential, anywhere in history |
| Code scan (Bandit) | A medium or high severity Python finding |
| Workflow scan (zizmor) | An unsafe GitHub Actions pattern |
| Dependency review | Adding a dependency with a known vulnerability |
| scan | Reachlight's own policy: an "Act now" finding in this repository |

## Guidelines

- Keep the core free of third-party packages. `anthropic` is the only optional one.
- Treat scanned repositories as hostile: never run their code, and watch for regular expressions that can stall on
  crafted input.
- Add a test for behaviour you change. Build fake secrets in tests by joining strings, so secret scanners stay quiet.
- Pin GitHub Actions to a full commit SHA, with the version in a comment.
- Never commit `data/`, reports or SBOMs.
- If a change sends data somewhere new, add it to the table in [SECURITY.md](SECURITY.md).

Report security problems privately, as [SECURITY.md](SECURITY.md#9-reporting-a-vulnerability-in-this-tool) describes.
