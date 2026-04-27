"""
AI-Generated Code Detector

Detects patterns characteristic of AI-generated (vibe-coded) code:
- Hallucinated API calls that don't exist in the package
- Fake/hollow test suites that test nothing
- Plausible-looking but logically broken code
- Overconfident error handling (broad except, silent failures)
- Inconsistent style suggesting multiple AI generations mixed together
"""

import re
import ast
import math
from typing import Optional
from vibecheck.models import Finding, Severity, Category


# ─── Hallucination Patterns ───────────────────────────────────────────────────
# Methods/attributes commonly hallucinated by LLMs

HALLUCINATED_STDLIB = [
    # os module
    (r"os\.path\.exists_or_create\b", "os.path.exists_or_create does not exist. Use os.makedirs(path, exist_ok=True)"),
    (r"os\.mkdirp\b", "os.mkdirp does not exist. Use os.makedirs(path, exist_ok=True)"),
    (r"os\.path\.is_absolute_path\b", "os.path.is_absolute_path does not exist. Use os.path.isabs()"),
    # str methods
    (r"\.remove_prefix\s*\(", "str.remove_prefix does not exist. Use str.removeprefix() (Python 3.9+) or slicing"),
    (r"\.remove_suffix\s*\(", "str.remove_suffix does not exist. Use str.removesuffix() (Python 3.9+) or slicing"),
    (r"\.strip_prefix\s*\(", "str.strip_prefix does not exist. Use str.removeprefix()"),
    # list methods
    (r"\.find\s*\(\s*[^)]+\)\s*(?!.*\.find)", "list.find() does not exist. Use list.index() or 'x in lst'"),
    # dict methods
    (r"\.has_key\s*\(", "dict.has_key() was removed in Python 3. Use 'key in dict'"),
    # json
    (r"json\.loads_safe\b", "json.loads_safe does not exist. Use a try/except around json.loads()"),
    # requests
    (r"requests\.get_json\b", "requests.get_json does not exist. Use requests.get(...).json()"),
    (r"requests\.post_json\b", "requests.post_json does not exist. Use requests.post(..., json=data)"),
    # pathlib
    (r"Path\.mkdir_p\b", "Path.mkdir_p does not exist. Use Path.mkdir(parents=True, exist_ok=True)"),
    # asyncio
    (r"asyncio\.run_until_complete\b", "asyncio.run_until_complete is a loop method. Use asyncio.run() instead"),
    # datetime
    (r"datetime\.now\(\)\.to_timestamp\(\)", "datetime has no to_timestamp(). Use .timestamp()"),
]

HALLUCINATED_COMMON_LIBS = [
    # SQLAlchemy
    (r"\.filter_by_id\s*\(", "SQLAlchemy has no filter_by_id(). Use .filter_by(id=...) or .get()"),
    (r"session\.find\s*\(", "SQLAlchemy session has no find(). Use session.query().filter() or session.get()"),
    # FastAPI
    (r"app\.route\s*\(", "FastAPI uses @app.get/@app.post, not @app.route (that's Flask)"),
    (r"request\.get_json\s*\(", "FastAPI: use await request.json() not request.get_json()"),
    # Pandas
    (r"df\.filter_rows\s*\(", "pandas has no filter_rows(). Use df[df.column == value] or df.query()"),
    (r"df\.rename_columns\s*\(", "pandas has no rename_columns(). Use df.rename(columns={...})"),
    (r"df\.drop_duplicates_by\s*\(", "pandas drop_duplicates() doesn't take 'by' kwarg. Use subset="),
    # NumPy
    (r"np\.array_from_list\s*\(", "np.array_from_list doesn't exist. Just use np.array(list)"),
    # Django
    (r"\.objects\.find\s*\(", "Django ORM has no find(). Use .filter() or .get()"),
    (r"\.objects\.search\s*\(", "Django ORM has no search(). Use .filter() with Q objects"),
]

COMPILED_HALLUCINATIONS = [
    (re.compile(pattern, re.MULTILINE), msg)
    for pattern, msg in HALLUCINATED_STDLIB + HALLUCINATED_COMMON_LIBS
]


# ─── Vibe Coding Patterns ─────────────────────────────────────────────────────
# Logically plausible-looking code that is actually broken or useless

VIBE_PATTERNS = [
    # Silent broad exception handling — AI loves this
    (
        re.compile(r"except\s+Exception\s*(?:as\s+\w+)?\s*:\s*\n\s+pass\b", re.MULTILINE),
        "Silent broad exception catch",
        "Catching all exceptions silently hides errors. Catch specific exceptions or at least log the error.",
        Severity.HIGH,
    ),
    (
        re.compile(r"except\s*:\s*\n\s+pass\b", re.MULTILINE),
        "Bare except with pass",
        "Bare except silently swallows ALL exceptions including KeyboardInterrupt and SystemExit.",
        Severity.CRITICAL,
    ),
    # Returning None implicitly when exception occurs (common AI pattern)
    (
        re.compile(r"except\s+(?:Exception|[\w.]+)\s*(?:as\s+\w+)?\s*:\s*\n\s+return\s+None\b", re.MULTILINE),
        "Silent None return on exception",
        "Returning None on exception makes errors invisible to callers. Raise, log, or use a Result type.",
        Severity.HIGH,
    ),
    # Comparing to True/False explicitly
    (
        re.compile(r"(?:if|while)\s+\w[\w.]*\s*==\s*(?:True|False)\b", re.MULTILINE),
        "Explicit comparison to True/False",
        "Use 'if x:' not 'if x == True:'. Explicit bool comparison is an AI code smell.",
        Severity.LOW,
    ),
    # Unused loop variable with underscore but then used
    (
        re.compile(r"for\s+_\s+in\s+.+:\s*\n(?:\s+.+\n)*\s+.*\b_\b", re.MULTILINE),
        "Underscore variable used in loop body",
        "Variable named _ is conventionally unused, but it's being referenced in the loop body.",
        Severity.MEDIUM,
    ),
    # type: ignore everywhere — AI adding these to suppress its own errors
    (
        re.compile(r"#\s*type:\s*ignore", re.MULTILINE),
        "type: ignore comment",
        "type: ignore suppresses type errors without fixing them. Usually added by AI to silence its own mistakes.",
        Severity.MEDIUM,
    ),
    # Mutable default argument
    (
        re.compile(r"def\s+\w+\s*\([^)]*=\s*(?:\[\]|\{\}|\(\))", re.MULTILINE),
        "Mutable default argument",
        "Mutable default arguments are shared across all calls. Use None and create inside the function.",
        Severity.HIGH,
    ),
    # Redundant double negative
    (
        re.compile(r"not\s+(?:not\b|\(not\b)", re.MULTILINE),
        "Double negation",
        "Double negation (not not x) is confusing. Use bool(x) or just x in boolean context.",
        Severity.LOW,
    ),
    # TODO left in with confident surrounding code — AI pattern
    (
        re.compile(r"#\s*TODO:?\s+(?:implement|add|fix|handle)\b.{0,60}$", re.MULTILINE | re.IGNORECASE),
        "Unimplemented TODO in AI-generated code",
        "AI often generates TODO placeholders for logic it didn't implement. This may be a stub masquerading as real code.",
        Severity.MEDIUM,
    ),
]


# ─── Fake Test Detector ───────────────────────────────────────────────────────

FAKE_TEST_PATTERNS = [
    # Test that only asserts True
    (
        re.compile(r"def\s+test_\w+[^:]*:\s*\n(?:\s+.+\n)*\s+assert\s+True\b", re.MULTILINE),
        "Test always passes (assert True)",
        "This test always passes and tests nothing. It's a placeholder AI generates when it doesn't know what to test.",
        Severity.CRITICAL,
    ),
    # Test with no assertions — only flag if no assert anywhere in the function block
    (
        re.compile(
            r"def\s+test_\w+[^:]*:\s*\n"
            r"((?!.*\bassert\b)(?:\s+[^\n]+\n)){2,}\s*$",
            re.MULTILINE
        ),
        "Test with no assertions",
        "A test without assertions always passes regardless of behavior. Add assertions to verify actual outcomes.",
        Severity.HIGH,
    ),
    # Test that only checks type, not value
    (
        re.compile(r"assert\s+isinstance\s*\([^)]+\)\s*$", re.MULTILINE),
        "Test only checks isinstance, not value",
        "Checking only the type doesn't verify the actual content or behavior. Add value assertions.",
        Severity.MEDIUM,
    ),
    # Mock everything including the thing being tested
    (
        re.compile(r"@patch\(['\"][\w.]+['\"],?\s*MagicMock\(\)\)", re.MULTILINE),
        "Mocking the function under test",
        "If you mock the function being tested, you're testing the mock not your code. This is a common AI test anti-pattern.",
        Severity.HIGH,
    ),
]


# ─── AI Fingerprint Detector ──────────────────────────────────────────────────
# Statistical signals that code was AI-generated

def detect_ai_fingerprints(code: str) -> float:
    """
    Returns probability (0-1) that code was AI-generated.
    Based on statistical patterns LLMs exhibit.
    """
    signals = []

    # 1. Sentence uniformity in comments (LLMs write very uniform comment lengths)
    comments = re.findall(r"#\s*(.+)$", code, re.MULTILINE)
    if len(comments) >= 5:
        lengths = [len(c) for c in comments]
        avg = sum(lengths) / len(lengths)
        variance = sum((l - avg) ** 2 for l in lengths) / len(lengths)
        cv = (variance ** 0.5) / avg if avg > 0 else 1.0
        if cv < 0.25:
            signals.append(0.7)  # Suspiciously uniform comment lengths

    # 2. Docstring in every function (LLMs always add docstrings)
    functions = re.findall(r"def\s+\w+[^:]*:", code)
    docstrings = re.findall(r'def\s+\w+[^:]*:\s*\n\s+"""', code)
    if len(functions) >= 3 and len(docstrings) / max(len(functions), 1) > 0.8:
        signals.append(0.6)  # Every function has a docstring

    # 3. Overly descriptive variable names (AI loves these)
    descriptive = re.findall(
        r"\b(result_value|current_item|temp_variable|error_message|success_flag|"
        r"is_valid_flag|return_value|output_list|input_data|response_data)\b",
        code
    )
    if len(descriptive) >= 2:
        signals.append(0.65)

    # 4. Comments that describe what the code does (not why) — LLM pattern
    what_comments = re.findall(
        r"#\s*(?:Loop through|Iterate over|Check if|Get the|Set the|Return the|"
        r"Calculate the|Initialize the|Create a|Define a|Add the|Remove the)",
        code, re.IGNORECASE
    )
    if len(what_comments) >= 3:
        signals.append(0.75)

    # 5. Suspiciously complete error handling on every operation
    try_blocks = len(re.findall(r"\btry\b\s*:", code))
    total_lines = len(code.splitlines())
    if total_lines > 20 and try_blocks / (total_lines / 10) > 1.5:
        signals.append(0.6)  # Excessive try/except density

    # 6. Type hints on everything (LLMs are very thorough about this)
    typed_args = len(re.findall(r"\w+:\s*(?:str|int|float|bool|list|dict|Optional|List|Dict|Any|Union)", code))
    if total_lines > 30 and typed_args > 10:
        signals.append(0.55)

    if not signals:
        return 0.0

    # Weighted combination
    return round(min(sum(signals) / len(signals) + 0.1 * (len(signals) - 1), 0.98), 3)


# ─── Main Detector ────────────────────────────────────────────────────────────

def detect(file_path: str, code: str, diff_lines: set[int]) -> list[Finding]:
    """
    Run all detectors on a file's code.
    Only reports findings on lines that are in the diff (changed lines).
    """
    findings = []
    lines = code.splitlines()
    ai_prob = detect_ai_fingerprints(code)

    def line_in_diff(line_no: int) -> bool:
        return not diff_lines or line_no in diff_lines

    def make_finding(line_no: int, severity: Severity, category: Category,
                     title: str, explanation: str, suggestion: str,
                     confidence: float = 0.85) -> Finding:
        snippet = ""
        if 0 < line_no <= len(lines):
            start = max(0, line_no - 2)
            end = min(len(lines), line_no + 1)
            snippet = "\n".join(lines[start:end])
        return Finding(
            file=file_path,
            line=line_no,
            severity=severity,
            category=category,
            title=title,
            explanation=explanation,
            suggestion=suggestion,
            confidence=confidence,
            code_snippet=snippet,
            ai_generated_probability=ai_prob,
        )

    # ── Hallucination check ──
    for pattern, message in COMPILED_HALLUCINATIONS:
        for match in pattern.finditer(code):
            line_no = code[:match.start()].count("\n") + 1
            if not line_in_diff(line_no):
                continue
            findings.append(make_finding(
                line_no=line_no,
                severity=Severity.CRITICAL,
                category=Category.HALLUCINATION,
                title=f"Hallucinated API: {match.group(0).strip()}",
                explanation=message,
                suggestion="Check the official documentation for the correct method name.",
                confidence=0.95,
            ))

    # ── Vibe coding patterns ──
    for pattern, title, explanation, severity in VIBE_PATTERNS:
        for match in pattern.finditer(code):
            line_no = code[:match.start()].count("\n") + 1
            if not line_in_diff(line_no):
                continue
            findings.append(make_finding(
                line_no=line_no,
                severity=severity,
                category=Category.VIBE_CODING,
                title=title,
                explanation=explanation,
                suggestion="Review this pattern carefully — it's commonly introduced by AI code generation.",
                confidence=0.80,
            ))

    # ── Fake test detection ──
    if "test_" in file_path or file_path.endswith("_test.py") or "/tests/" in file_path:
        for pattern, title, explanation, severity in FAKE_TEST_PATTERNS:
            for match in pattern.finditer(code):
                line_no = code[:match.start()].count("\n") + 1
                if not line_in_diff(line_no):
                    continue
                findings.append(make_finding(
                    line_no=line_no,
                    severity=severity,
                    category=Category.FAKE_TESTS,
                    title=title,
                    explanation=explanation,
                    suggestion="Write assertions that verify actual behavior, not just that code runs.",
                    confidence=0.90,
                ))

    # Deduplicate by (line, title)
    seen = set()
    unique = []
    for f in findings:
        key = (f.line, f.title)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    return unique
