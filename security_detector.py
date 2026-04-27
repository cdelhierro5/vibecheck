"""
Security Detector

Catches security vulnerabilities commonly introduced by AI-generated code.
These differ from generic security scanners — they focus specifically on
patterns LLMs introduce when they prioritize "working demo" over security.
"""

import re
from vibecheck.models import Finding, Severity, Category


SECURITY_PATTERNS = [
    # Hardcoded secrets — AI puts these in "for demo purposes"
    (
        re.compile(
            r'(?:password|passwd|secret|api_key|apikey|token|auth|credential)\s*=\s*["\'][^"\']{4,}["\']',
            re.IGNORECASE | re.MULTILINE
        ),
        "Hardcoded secret or credential",
        "AI frequently hardcodes secrets 'for simplicity'. This must never reach version control.",
        Severity.CRITICAL,
        0.95,
    ),
    # SQL injection via f-string or concatenation
    (
        re.compile(
            r'(?:execute|cursor\.execute|query)\s*\(\s*(?:f["\']|["\'].*?\+)',
            re.MULTILINE
        ),
        "Potential SQL injection",
        "SQL query built with f-string or concatenation. AI often generates this pattern. Use parameterized queries.",
        Severity.CRITICAL,
        0.90,
    ),
    # Shell injection
    (
        re.compile(
            r'(?:os\.system|subprocess\.(?:call|run|Popen))\s*\([^)]*(?:f["\']|\+\s*\w)',
            re.MULTILINE
        ),
        "Potential shell injection",
        "Shell command built with string interpolation. AI generates this when asked to 'run commands dynamically'.",
        Severity.CRITICAL,
        0.90,
    ),
    # Debug mode left on
    (
        re.compile(r'(?:app\.run|debug)\s*\([^)]*debug\s*=\s*True', re.MULTILINE | re.IGNORECASE),
        "Debug mode enabled",
        "debug=True left in code. AI adds this to make demos work, but it exposes stack traces in production.",
        Severity.HIGH,
        0.95,
    ),
    # Disable SSL verification
    (
        re.compile(r'verify\s*=\s*False', re.MULTILINE),
        "SSL verification disabled",
        "verify=False disables certificate validation. AI adds this to fix SSL errors instead of fixing the cert.",
        Severity.HIGH,
        0.90,
    ),
    # Pickle deserialization
    (
        re.compile(r'pickle\.loads?\s*\(', re.MULTILINE),
        "Unsafe pickle deserialization",
        "pickle.load() on untrusted data allows arbitrary code execution. Use json or a safe serialization format.",
        Severity.HIGH,
        0.85,
    ),
    # eval on user input
    (
        re.compile(r'eval\s*\(\s*(?:request|input|data|user|payload)', re.MULTILINE | re.IGNORECASE),
        "eval() on user-controlled input",
        "eval() on user input is arbitrary code execution. AI generates this for 'dynamic evaluation' features.",
        Severity.CRITICAL,
        0.98,
    ),
    # Weak hash
    (
        re.compile(r'hashlib\.(?:md5|sha1)\s*\(', re.MULTILINE),
        "Weak hash algorithm",
        "MD5 and SHA1 are broken for security purposes. AI uses them by default. Use SHA-256 or bcrypt for passwords.",
        Severity.HIGH,
        0.85,
    ),
    # Random not cryptographically secure
    (
        re.compile(r'random\.(?:randint|choice|random)\s*\(.*(?:token|secret|key|password|salt)', re.MULTILINE | re.IGNORECASE),
        "Non-cryptographic random for security value",
        "random module is not cryptographically secure. Use secrets.token_hex() or os.urandom() for security tokens.",
        Severity.HIGH,
        0.88,
    ),
    # CORS allow all
    (
        re.compile(r'(?:allow_origins|CORS_ORIGIN)\s*[=:]\s*["\']?\*["\']?', re.MULTILINE),
        "CORS wildcard origin",
        "Allowing all origins (CORS *) is insecure for authenticated APIs. AI adds this 'to make it work'.",
        Severity.MEDIUM,
        0.80,
    ),
]

COMPILED_SECURITY = [
    (pattern, title, explanation, severity, confidence)
    for pattern, title, explanation, severity, confidence in SECURITY_PATTERNS
]


def detect(file_path: str, code: str, diff_lines: set[int]) -> list[Finding]:
    """Detect security issues in AI-generated code."""
    findings = []
    lines = code.splitlines()

    def line_in_diff(line_no: int) -> bool:
        return not diff_lines or line_no in diff_lines

    for pattern, title, explanation, severity, confidence in COMPILED_SECURITY:
        for match in pattern.finditer(code):
            line_no = code[:match.start()].count("\n") + 1
            if not line_in_diff(line_no):
                continue

            start = max(0, line_no - 2)
            end = min(len(lines), line_no + 1)
            snippet = "\n".join(lines[start:end])

            findings.append(Finding(
                file=file_path,
                line=line_no,
                severity=severity,
                category=Category.SECURITY,
                title=title,
                explanation=explanation,
                suggestion="Review this security pattern carefully before merging.",
                confidence=confidence,
                code_snippet=snippet,
            ))

    return findings
