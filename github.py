"""
GitHub Provider

Fetches PR diffs from GitHub API and posts review comments.
Supports both PR comments and inline file comments.
"""

import os
import re
import json
import urllib.request
import urllib.error
from dataclasses import dataclass
from typing import Optional
from vibecheck.models import Finding, ReviewResult


@dataclass
class PRInfo:
    owner: str
    repo: str
    number: int
    base_sha: str
    head_sha: str
    title: str
    files: list[dict]


class GitHubProvider:
    """
    GitHub API client for PR review.
    Uses only stdlib urllib — no httpx/requests dependency needed.
    """

    BASE = "https://api.github.com"

    def __init__(self, token: str):
        self.token = token
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github.v3+json",
            "Content-Type": "application/json",
            "User-Agent": "VibeCheck/1.0",
        }

    def _request(self, method: str, url: str, body: Optional[dict] = None) -> dict | list:
        data = json.dumps(body).encode() if body else None
        req = urllib.request.Request(url, data=data, headers=self.headers, method=method)
        try:
            with urllib.request.urlopen(req) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"GitHub API error {e.code}: {e.read().decode()}")

    def get_pr_info(self, owner: str, repo: str, pr_number: int) -> PRInfo:
        """Fetch PR metadata."""
        pr = self._request("GET", f"{self.BASE}/repos/{owner}/{repo}/pulls/{pr_number}")
        files = self._request("GET", f"{self.BASE}/repos/{owner}/{repo}/pulls/{pr_number}/files")
        return PRInfo(
            owner=owner,
            repo=repo,
            number=pr_number,
            base_sha=pr["base"]["sha"],
            head_sha=pr["head"]["sha"],
            title=pr["title"],
            files=files if isinstance(files, list) else [],
        )

    def get_file_content(self, owner: str, repo: str, path: str, ref: str) -> Optional[str]:
        """Fetch file content at a specific git ref."""
        try:
            import base64
            data = self._request(
                "GET",
                f"{self.BASE}/repos/{owner}/{repo}/contents/{path}?ref={ref}"
            )
            if isinstance(data, dict) and data.get("encoding") == "base64":
                return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
            return None
        except Exception:
            return None

    def parse_diff_lines(self, patch: str) -> set[int]:
        """
        Parse a unified diff patch and return the set of added line numbers.
        Only lines starting with '+' (additions) are returned.
        """
        added_lines = set()
        if not patch:
            return added_lines

        current_line = 0
        for line in patch.splitlines():
            hunk_match = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
            if hunk_match:
                current_line = int(hunk_match.group(1)) - 1
                continue
            if line.startswith("+") and not line.startswith("+++"):
                current_line += 1
                added_lines.add(current_line)
            elif line.startswith("-") and not line.startswith("---"):
                pass  # Removed lines don't change current_line
            else:
                current_line += 1

        return added_lines

    def post_pr_comment(self, owner: str, repo: str, pr_number: int, body: str) -> dict:
        """Post a general PR comment (summary)."""
        return self._request(
            "POST",
            f"{self.BASE}/repos/{owner}/{repo}/issues/{pr_number}/comments",
            body={"body": body},
        )

    def post_inline_comment(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        commit_sha: str,
        path: str,
        line: int,
        body: str,
    ) -> Optional[dict]:
        """Post an inline review comment on a specific line."""
        try:
            return self._request(
                "POST",
                f"{self.BASE}/repos/{owner}/{repo}/pulls/{pr_number}/comments",
                body={
                    "body": body,
                    "commit_id": commit_sha,
                    "path": path,
                    "line": line,
                    "side": "RIGHT",
                },
            )
        except Exception:
            # Inline comments can fail if the line isn't in the diff context
            return None

    def submit_review(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        commit_sha: str,
        findings: list[Finding],
        block_merge: bool = False,
    ) -> dict:
        """
        Submit a full review with inline comments.
        Uses the Reviews API to batch all comments in one request.
        """
        comments = []
        for f in findings:
            comments.append({
                "path": f.file,
                "line": f.line,
                "side": "RIGHT",
                "body": f.to_github_comment(),
            })

        event = "REQUEST_CHANGES" if block_merge else "COMMENT"
        body = self._build_review_body(findings, block_merge)

        return self._request(
            "POST",
            f"{self.BASE}/repos/{owner}/{repo}/pulls/{pr_number}/reviews",
            body={
                "commit_id": commit_sha,
                "body": body,
                "event": event,
                "comments": comments[:50],  # GitHub limit
            },
        )

    def _build_review_body(self, findings: list[Finding], block_merge: bool) -> str:
        total = len(findings)
        critical = sum(1 for f in findings if f.severity.value == "critical")
        high = sum(1 for f in findings if f.severity.value == "high")

        lines = ["## 🛡️ VibeCheck — AI Code Review", ""]

        if total == 0:
            lines.append("✅ **No AI-specific issues detected.** This PR looks clean.")
        else:
            if block_merge:
                lines.append(f"🚫 **Blocking merge** — {critical} critical issue(s) found.")
            else:
                lines.append(f"Found **{total} issue(s)** to review before merging.")
            lines.append("")
            lines.append(f"| Severity | Count |")
            lines.append(f"|---|---|")
            if critical:
                lines.append(f"| 🔴 Critical | {critical} |")
            if high:
                lines.append(f"| 🟠 High | {high} |")
            med = sum(1 for f in findings if f.severity.value == "medium")
            low = sum(1 for f in findings if f.severity.value == "low")
            if med:
                lines.append(f"| 🟡 Medium | {med} |")
            if low:
                lines.append(f"| 🔵 Low | {low} |")

            # Group by category
            from collections import Counter
            cats = Counter(f.category.value for f in findings)
            lines.append("")
            lines.append("**Issues by type:**")
            for cat, count in cats.most_common():
                lines.append(f"- `{cat}`: {count}")

        lines.append("")
        lines.append("---")
        lines.append("*[VibeCheck](https://github.com/cdelhierro5/vibecheck) — AI-aware code review*")

        return "\n".join(lines)


def parse_pr_url(url: str) -> tuple[str, str, int]:
    """
    Parse a GitHub PR URL into (owner, repo, pr_number).
    Supports: https://github.com/owner/repo/pull/123
    """
    match = re.match(
        r"https?://github\.com/([^/]+)/([^/]+)/pull/(\d+)",
        url.strip()
    )
    if not match:
        raise ValueError(f"Invalid GitHub PR URL: {url}")
    return match.group(1), match.group(2), int(match.group(3))
