"""
VibeCheck Test Suite
Run: pytest tests/ -v
"""

import pytest
from vibecheck.models import Severity, Category, Finding, ReviewResult
from vibecheck.detectors import ai_detector, security_detector, dependency_detector


# ─── Helpers ─────────────────────────────────────────────────────────────────

def findings_for(code: str, file="test.py", detector="ai"):
    if detector == "ai":
        return ai_detector.detect(file, code, set())
    elif detector == "security":
        return security_detector.detect(file, code, set())
    elif detector == "dependency":
        return dependency_detector.detect(file, code, set())

def has_finding(findings, category=None, severity=None, title_contains=None):
    for f in findings:
        if category and f.category != category:
            continue
        if severity and f.severity != severity:
            continue
        if title_contains and title_contains.lower() not in f.title.lower():
            continue
        return True
    return False


# ─── Hallucination Detection ─────────────────────────────────────────────────

class TestHallucinationDetection:

    def test_os_path_exists_or_create(self):
        code = "if os.path.exists_or_create('/tmp/mydir'):\n    pass"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.HALLUCINATION)

    def test_dict_has_key(self):
        code = "if my_dict.has_key('foo'):\n    print('yes')"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.HALLUCINATION)

    def test_json_loads_safe(self):
        code = "data = json.loads_safe(raw_text)"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.HALLUCINATION)

    def test_requests_get_json(self):
        code = "data = requests.get_json('https://api.example.com/data')"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.HALLUCINATION)

    def test_fastapi_app_route(self):
        code = "@app.route('/users', methods=['GET'])\ndef get_users():\n    pass"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.HALLUCINATION)

    def test_pandas_filter_rows(self):
        code = "result = df.filter_rows(lambda x: x['age'] > 18)"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.HALLUCINATION)

    def test_django_objects_search(self):
        code = "users = User.objects.search(name='Carlos')"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.HALLUCINATION)

    def test_clean_code_no_hallucination(self):
        code = """
def get_users(db):
    return db.query(User).filter(User.active == True).all()
"""
        findings = findings_for(code)
        assert not has_finding(findings, category=Category.HALLUCINATION)


# ─── Vibe Coding Detection ────────────────────────────────────────────────────

class TestVibeCodingDetection:

    def test_silent_broad_exception(self):
        code = "try:\n    do_something()\nexcept Exception as e:\n    pass"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.VIBE_CODING)

    def test_bare_except_pass(self):
        code = "try:\n    risky()\nexcept:\n    pass"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.VIBE_CODING, severity=Severity.CRITICAL)

    def test_mutable_default_argument(self):
        code = "def process(items=[]):\n    items.append(1)\n    return items"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.VIBE_CODING)

    def test_type_ignore_comment(self):
        code = "result = my_func(x)  # type: ignore"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.VIBE_CODING)

    def test_explicit_true_comparison(self):
        code = "if is_valid == True:\n    proceed()"
        findings = findings_for(code)
        assert has_finding(findings, category=Category.VIBE_CODING)

    def test_clean_exception_handling(self):
        code = """
try:
    result = parse_data(raw)
except ValueError as e:
    logger.error(f"Parse error: {e}")
    raise
"""
        findings = findings_for(code)
        assert not has_finding(findings, category=Category.VIBE_CODING)


# ─── Fake Test Detection ─────────────────────────────────────────────────────

class TestFakeTestDetection:

    def test_assert_true(self):
        code = "def test_user_creation():\n    user = User('Carlos')\n    assert True"
        findings = findings_for(code, file="tests/test_users.py")
        assert has_finding(findings, category=Category.FAKE_TESTS, severity=Severity.CRITICAL)

    def test_only_isinstance(self):
        code = "def test_result_type():\n    result = compute()\n    assert isinstance(result, dict)"
        findings = findings_for(code, file="tests/test_compute.py")
        assert has_finding(findings, category=Category.FAKE_TESTS)

    def test_good_test_not_flagged(self):
        code = """
def test_user_creation():
    user = User(name='Carlos', email='carlos@example.com')
    assert user.name == 'Carlos'
    assert user.email == 'carlos@example.com'
    assert user.id is not None
"""
        findings = findings_for(code, file="tests/test_users.py")
        assert not has_finding(findings, category=Category.FAKE_TESTS)


# ─── Security Detection ───────────────────────────────────────────────────────

class TestSecurityDetection:

    def test_hardcoded_password(self):
        code = 'password = "supersecret123"'
        findings = findings_for(code, detector="security")
        assert has_finding(findings, category=Category.SECURITY, severity=Severity.CRITICAL)

    def test_hardcoded_api_key(self):
        code = 'api_key = "sk-abcdef123456789"'
        findings = findings_for(code, detector="security")
        assert has_finding(findings, category=Category.SECURITY)

    def test_sql_injection_fstring(self):
        code = 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")'
        findings = findings_for(code, detector="security")
        assert has_finding(findings, category=Category.SECURITY, severity=Severity.CRITICAL)

    def test_eval_on_request(self):
        code = "result = eval(request.get('expression'))"
        findings = findings_for(code, detector="security")
        assert has_finding(findings, category=Category.SECURITY, severity=Severity.CRITICAL)

    def test_ssl_verify_false(self):
        code = "response = requests.get(url, verify=False)"
        findings = findings_for(code, detector="security")
        assert has_finding(findings, category=Category.SECURITY)

    def test_debug_mode_true(self):
        code = "app.run(host='0.0.0.0', port=5000, debug=True)"
        findings = findings_for(code, detector="security")
        assert has_finding(findings, category=Category.SECURITY)

    def test_weak_hash(self):
        code = "digest = hashlib.md5(password.encode()).hexdigest()"
        findings = findings_for(code, detector="security")
        assert has_finding(findings, category=Category.SECURITY)

    def test_safe_parameterized_query(self):
        code = 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'
        findings = findings_for(code, detector="security")
        assert not has_finding(findings, category=Category.SECURITY, severity=Severity.CRITICAL)


# ─── Dependency Detection ─────────────────────────────────────────────────────

class TestDependencyDetection:

    def test_hallucinated_package(self):
        code = "from flask_sqlalchemy_utils import BaseModel"
        findings = findings_for(code, detector="dependency")
        assert has_finding(findings, category=Category.DEPENDENCY)

    def test_django_rest_framework_wrong(self):
        code = "from django_rest_framework import serializers"
        findings = findings_for(code, detector="dependency")
        assert has_finding(findings, category=Category.DEPENDENCY)

    def test_removed_dict_has_key_import(self):
        code = "from flask_restplus import Api, Resource"
        findings = findings_for(code, detector="dependency")
        assert has_finding(findings, category=Category.DEPENDENCY)

    def test_normal_import_safe(self):
        code = "from fastapi import FastAPI, Depends\nfrom sqlalchemy.orm import Session"
        findings = findings_for(code, detector="dependency")
        assert len(findings) == 0


# ─── AI Fingerprint Detection ─────────────────────────────────────────────────

class TestAIFingerprintDetection:

    def test_what_comments_flagged(self):
        code = """
# Loop through all users
for user in users:
    # Check if user is active
    if user.active:
        # Get the user email
        email = user.email
        # Set the notification flag
        user.notified = True
"""
        prob = ai_detector.detect_ai_fingerprints(code)
        assert prob >= 0.5, f"Expected high AI probability, got {prob}"

    def test_natural_code_low_probability(self):
        code = """
# Users who haven't logged in for 30 days are considered inactive.
# We skip bots and service accounts since they have different activity patterns.
for user in users:
    if user.last_login < cutoff and not user.is_service_account:
        deactivate(user)
"""
        prob = ai_detector.detect_ai_fingerprints(code)
        assert prob <= 0.6, f"Expected low AI probability, got {prob}"


# ─── Model Tests ──────────────────────────────────────────────────────────────

class TestModels:

    def test_finding_github_comment_format(self):
        f = Finding(
            file="src/api.py",
            line=42,
            severity=Severity.CRITICAL,
            category=Category.HALLUCINATION,
            title="Hallucinated API",
            explanation="This method doesn't exist",
            suggestion="Use the correct method",
            confidence=0.95,
        )
        comment = f.to_github_comment()
        assert "VibeCheck" in comment
        assert "Hallucinated API" in comment
        assert "95%" in comment

    def test_review_result_summary_no_findings(self):
        result = ReviewResult(pr_url="https://github.com/test/repo/pull/1")
        assert "No AI-specific issues" in result.summary()
        assert not result.should_block

    def test_review_result_summary_with_critical(self):
        result = ReviewResult(pr_url="https://github.com/test/repo/pull/1")
        result.findings.append(Finding(
            file="app.py", line=1,
            severity=Severity.CRITICAL, category=Category.SECURITY,
            title="SQL injection", explanation="Bad", suggestion="Fix it",
            confidence=0.9,
        ))
        assert result.should_block
        assert "critical" in result.summary()

    def test_review_result_high_no_block(self):
        result = ReviewResult(pr_url="https://github.com/test/repo/pull/1")
        result.findings.append(Finding(
            file="app.py", line=1,
            severity=Severity.HIGH, category=Category.VIBE_CODING,
            title="Silent exception", explanation="Bad", suggestion="Fix it",
            confidence=0.8,
        ))
        assert not result.should_block  # Only critical blocks


# ─── GitHub Provider Tests ────────────────────────────────────────────────────

class TestGitHubProvider:

    def test_parse_pr_url_valid(self):
        from vibecheck.providers.github import parse_pr_url
        owner, repo, number = parse_pr_url("https://github.com/cdelhierro5/vibecheck/pull/42")
        assert owner == "cdelhierro5"
        assert repo == "vibecheck"
        assert number == 42

    def test_parse_pr_url_invalid(self):
        from vibecheck.providers.github import parse_pr_url
        with pytest.raises(ValueError):
            parse_pr_url("https://github.com/owner/repo")

    def test_parse_diff_lines(self):
        from vibecheck.providers.github import GitHubProvider
        gh = GitHubProvider(token="fake")
        patch = "@@ -1,5 +1,7 @@\n context\n+added line 1\n context\n+added line 2\n context"
        lines = gh.parse_diff_lines(patch)
        assert 2 in lines  # Line 2 was added
        assert 4 in lines  # Line 4 was added
        assert 1 not in lines
        assert 3 not in lines

    def test_parse_diff_empty_patch(self):
        from vibecheck.providers.github import GitHubProvider
        gh = GitHubProvider(token="fake")
        lines = gh.parse_diff_lines("")
        assert len(lines) == 0


# ─── CLI Tests ────────────────────────────────────────────────────────────────

class TestCLI:

    def test_local_review_runs(self, tmp_path):
        """Integration test: local review on a temp file."""
        bad_code = tmp_path / "bad.py"
        bad_code.write_text("""
password = "hardcoded123"

def process(items=[]):
    try:
        do_something()
    except:
        pass

def test_something():
    assert True
""")
        from vibecheck.reviewer import review_local
        result = review_local(str(bad_code))
        assert result.files_reviewed == 1
        assert len(result.findings) > 0
        # Should find hardcoded password (security) and bare except (vibe)
        categories = {f.category for f in result.findings}
        assert Category.SECURITY in categories or Category.VIBE_CODING in categories

    def test_local_review_clean_file(self, tmp_path):
        """Clean code should produce zero or minimal findings."""
        clean = tmp_path / "clean.py"
        clean.write_text("""
import logging

logger = logging.getLogger(__name__)


def process_users(users: list[dict]) -> list[str]:
    result = []
    for user in users:
        try:
            result.append(user["email"])
        except KeyError as e:
            logger.warning(f"Missing email for user: {e}")
    return result
""")
        from vibecheck.reviewer import review_local
        result = review_local(str(clean))
        critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
        assert len(critical) == 0

    def test_skip_non_code_files(self, tmp_path):
        """Should not review JSON, MD, lock files."""
        (tmp_path / "package.json").write_text('{"name": "test"}')
        (tmp_path / "README.md").write_text("# Hello")
        (tmp_path / "yarn.lock").write_text("# yarn lockfile v1")

        from vibecheck.reviewer import review_local
        result = review_local(str(tmp_path))
        assert result.files_reviewed == 0
