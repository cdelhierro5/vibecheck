# 🛡️ VibeCheck

**AI-aware code review that catches what generic reviewers miss.**

VibeCheck reviews Pull Requests specifically looking for the problems that AI-generated (vibe-coded) code introduces: hallucinated APIs, fake test suites, insecure shortcuts, and logically broken patterns that look plausible but fail at runtime.

[![CI](https://github.com/cdelhierro5/vibecheck/actions/workflows/ci.yml/badge.svg)](https://github.com/cdelhierro5/vibecheck/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)]()
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)]()
[![License](https://img.shields.io/badge/license-MIT-green)]()

---

## The problem nobody talks about

AI coding tools are fast. They produce code that looks complete, is well-formatted, passes linting, and often even passes tests. But they also introduce a specific class of bugs that existing tools don't catch:

- **Hallucinated APIs** — `requests.get_json()`, `json.loads_safe()`, `os.path.exists_or_create()` — methods that sound right but don't exist
- **Fake tests** — `assert True`, tests with no assertions, tests that mock the thing they're supposed to test
- **Vibe security** — `verify=False`, `debug=True`, hardcoded credentials, `eval(user_input)` — added "to make it work"
- **Silent failures** — `except: pass`, returning `None` on every exception, swallowing all errors
- **Ghost packages** — imports from PyPI packages that don't exist, or wrong install names

Traditional linters catch syntax. Generic AI reviewers catch style. VibeCheck catches the specific failure modes of AI-generated code.

---

## What makes it different

| Feature | VibeCheck | Generic AI reviewers | Linters |
|---|---|---|---|
| Hallucinated API detection | ✅ | ❌ | ❌ |
| Fake test detection | ✅ | Partial | ❌ |
| AI fingerprint probability | ✅ | ❌ | ❌ |
| Zero dependencies | ✅ | ❌ | Partial |
| Works on local files | ✅ | ❌ | ✅ |
| Block merge on critical | ✅ | Varies | ❌ |
| No API key required (local) | ✅ | ❌ | ✅ |

---

## Quick start

### Install

```bash
pip install git+https://github.com/cdelhierro5/vibecheck.git
```

### Review a PR

```bash
export GITHUB_TOKEN=your_token_here
vibecheck pr https://github.com/owner/repo/pull/123
```

### Review local files

```bash
vibecheck local ./src/
vibecheck local ./my_file.py
```

### Add to your repo (GitHub Action)

Create `.github/workflows/vibecheck.yml`:

```yaml
name: VibeCheck

on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

jobs:
  vibecheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install git+https://github.com/cdelhierro5/vibecheck.git
      - run: vibecheck pr ${{ github.event.pull_request.html_url }} --token ${{ secrets.GITHUB_TOKEN }}
```

That's it. VibeCheck will comment inline on every flagged line and post a summary review.

---

## Example output

### CLI

```
🛡️  VibeCheck — scanning src/api.py

src/api.py
────────────────────────────────────────────────────────────
  🔴 Line 6 · security · Hardcoded secret or credential
     AI frequently hardcodes secrets 'for simplicity'. This must never reach version control.
     → Review this security pattern carefully before merging.

  🔴 Line 11 · hallucination · Hallucinated API: .objects.search(
     Django ORM has no search(). Use .filter() with Q objects
     → Check the official documentation for the correct method name.
     🤖 98% probability of AI-generated code

  🔴 Line 21 · hallucination · Hallucinated API: requests.get_json
     requests.get_json does not exist. Use requests.get(...).json()
     → Check the official documentation for the correct method name.

  🟠 Line 14 · vibe_coding · Mutable default argument
     Mutable default arguments are shared across all calls.
     → Review this pattern carefully — commonly introduced by AI code generation.

  🟠 Line 22 · vibe_coding · Silent broad exception catch
     Catching all exceptions silently hides errors.
     → Catch specific exceptions or at least log the error.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  VIBECHECK SUMMARY
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Files reviewed:   1
  Lines reviewed:   31
  Total findings:   7 · 🔴 4 critical · 🟠 2 high · 🔵 1 low
  Processing time:  2ms

  ⛔ MERGE BLOCKED — critical issues must be resolved.
```

### GitHub PR comment

> 🔴 **[VibeCheck] AI Hallucination — Hallucinated API: requests.get_json**
>
> requests.get_json does not exist. Use requests.get(...).json()
>
> 💡 **Suggestion:** Check the official documentation for the correct method name.
>
> 🤖 *This code has a 98% probability of being AI-generated.*
>
> *Confidence: 95% · Severity: critical*

---

## Detection coverage

### 🔮 Hallucination detection

Catches methods and APIs that LLMs commonly invent:

**Python stdlib:**

| Hallucination | Reality |
|---|---|
| `os.path.exists_or_create()` | `os.makedirs(path, exist_ok=True)` |
| `os.mkdirp()` | `os.makedirs(path, exist_ok=True)` |
| `dict.has_key()` | `key in dict` (removed in Python 3) |
| `json.loads_safe()` | `try/except` around `json.loads()` |
| `str.remove_prefix()` | `str.removeprefix()` (different name) |
| `list.find()` | `list.index()` or `x in lst` |

**Common libraries:**

| Hallucination | Reality |
|---|---|
| `requests.get_json()` | `requests.get(...).json()` |
| `requests.post_json()` | `requests.post(..., json=data)` |
| `df.filter_rows()` | `df[df.col == val]` |
| `df.rename_columns()` | `df.rename(columns={...})` |
| `User.objects.search()` | `User.objects.filter()` |
| `User.objects.find()` | `User.objects.get()` |
| `@app.route()` in FastAPI | `@app.get()` / `@app.post()` |
| `session.find()` in SQLAlchemy | `session.query().filter()` |

### 🌊 Vibe coding patterns

Patterns that look correct but introduce bugs:

| Pattern | Why it's a problem |
|---|---|
| `except: pass` | Swallows ALL exceptions including `KeyboardInterrupt` |
| `except Exception as e: pass` | Silent failure — errors disappear |
| `def f(items=[])` | Mutable default shared across all calls |
| `if x == True:` | Redundant and signals AI-generated code |
| `# type: ignore` | AI adding these to suppress its own type errors |
| `return None` on exception | Callers can't tell if call succeeded |
| `not not x` | Double negation — use `bool(x)` |
| `# TODO: implement` with confident surrounding code | AI-generated stub |

### 🧪 Fake test detection

Tests that pass but test nothing:

| Anti-pattern | Problem |
|---|---|
| `assert True` | Always passes, tests nothing |
| Test with no assertions | Code runs but behavior isn't verified |
| `assert isinstance(result, dict)` | Verifies type, not content |
| `@patch(fn, MagicMock())` on the tested function | You're testing a mock |

### 🔒 Security patterns

AI-introduced security issues:

| Pattern | Severity |
|---|---|
| Hardcoded passwords/API keys/tokens | Critical |
| SQL injection via f-string | Critical |
| `eval(user_input)` | Critical |
| Shell injection via string interpolation | Critical |
| `verify=False` (SSL disabled) | High |
| `debug=True` | High |
| `pickle.loads()` on untrusted data | High |
| `hashlib.md5()` for passwords | High |
| `random.randint()` for security tokens | High |
| `CORS_ORIGIN = "*"` | Medium |

### 📦 Dependency detection

Packages that don't exist or have wrong install names:

| Wrong import | Correct |
|---|---|
| `flask_sqlalchemy_utils` | Use `flask-sqlalchemy` + `sqlalchemy-utils` separately |
| `django_rest_framework` | It's `rest_framework` (package: `djangorestframework`) |
| `flask_restplus` | Abandoned — use `flask-restx` |
| `sklearn_utils` | Doesn't exist — use `sklearn` |
| `import cv2` | Install name is `opencv-python` |
| `from PIL import Image` | Install name is `Pillow` |
| `import jwt` | Install name is `PyJWT` |
| `import yaml` | Install name is `PyYAML` |

### 🤖 AI fingerprint detection

VibeCheck estimates how likely a file was AI-generated (0–100%):

- Comment length uniformity (LLMs write unnaturally uniform comments)
- Docstring on every function
- Overly descriptive variable names (`result_value`, `current_item`, `success_flag`)
- "What" comments instead of "why" (`# Loop through all users`, `# Check if valid`)
- Excessive try/except density
- Type hints on every argument

Files above 65% probability are flagged in the summary.

---

## Architecture

```
vibecheck/
│
├── vibecheck/
│   ├── models.py                   # Finding, ReviewResult, Severity, Category
│   ├── reviewer.py                 # Orchestrator: review_pr(), review_local()
│   ├── cli.py                      # CLI entry point
│   │
│   ├── detectors/
│   │   ├── ai_detector.py          # Hallucinations, vibe patterns, fake tests, AI fingerprint
│   │   ├── security_detector.py    # Security vulnerabilities introduced by AI
│   │   └── dependency_detector.py  # Hallucinated package imports
│   │
│   └── providers/
│       └── github.py               # GitHub API: fetch diffs, post comments, submit reviews
│
├── tests/
│   └── test_vibecheck.py           # 42 tests
│
└── .github/
    └── workflows/
        └── vibecheck.yml           # Ready-to-use GitHub Action
```

**Zero runtime dependencies.** VibeCheck uses only Python stdlib (`re`, `ast`, `urllib`, `json`, `pathlib`). Install it anywhere without dependency conflicts.

---

## CLI reference

```bash
# Review a GitHub PR
vibecheck pr <url> [options]
  --token TOKEN      GitHub token (or GITHUB_TOKEN env var)
  --no-post          Don't post comments to GitHub
  --no-block         Don't block merge on critical issues
  --no-exit-code     Always exit 0 (useful for non-blocking CI)
  --verbose, -v      Show code snippets in output

# Review local files
vibecheck local <path> [options]
  --verbose, -v      Show code snippets in output
  --no-exit-code     Always exit 0
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | No critical findings, safe to merge |
| `1` | Critical findings found (merge blocked) |

Use `--no-exit-code` to make VibeCheck always comment without blocking CI.

---

## Configuration

No configuration file required. VibeCheck works out of the box.

For advanced usage, set these environment variables:

```bash
GITHUB_TOKEN=ghp_...          # Required for PR review
VIBECHECK_THRESHOLD=critical  # Minimum severity to post (critical/high/medium/low)
VIBECHECK_NO_BLOCK=1          # Never block merge (comment only)
```

---

## Running tests

```bash
git clone https://github.com/cdelhierro5/vibecheck
cd vibecheck
pip install -e .
pytest tests/ -v
```

```
42 tests: hallucination, vibe coding, fake tests, security, 
          dependency, AI fingerprint, models, GitHub provider, CLI
```

---

## Supported languages

Currently focused on Python. Partial support for:
- JavaScript/TypeScript (security patterns, vibe patterns)
- PHP, Ruby (security patterns)

Python coverage is deepest because that's where AI hallucinations are most common and most dangerous.

---

## Roadmap

- [ ] **JavaScript/TypeScript** deep support — hallucinated Node.js APIs, Promise misuse
- [ ] **`VIBECHECK.md`** — repo-level custom rules file (team conventions enforcement)
- [ ] **Pre-commit hook** — run VibeCheck before commit, not just at PR time
- [ ] **VS Code extension** — inline warnings as you type
- [ ] **GitLab MR support** — same functionality for GitLab merge requests
- [ ] **Auto-fix suggestions** — generate corrected code snippets for common hallucinations

---

## Contributing

New hallucination patterns are especially welcome — if you find an API that LLMs commonly invent, open a PR adding it to `ai_detector.py` with a test.

```bash
git clone https://github.com/cdelhierro5/vibecheck
cd vibecheck
pip install -e .
pytest tests/ -v   # All 42 should pass
```

Each new pattern needs: the regex, a clear explanation, a correct alternative, and a test that verifies it's detected and that clean code isn't flagged.

## License

MIT
