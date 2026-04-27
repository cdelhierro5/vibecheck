"""
Dependency Detector

Detects imports of packages that don't exist or are commonly hallucinated.
LLMs invent package names that sound plausible but aren't real PyPI packages.
"""

import re
from vibecheck.models import Finding, Severity, Category


# Packages that LLMs commonly hallucinate
HALLUCINATED_PACKAGES = {
    # Common hallucinations with what they probably meant
    "from flask_sqlalchemy_utils": "flask-sqlalchemy-utils doesn't exist. Use flask-sqlalchemy + sqlalchemy-utils separately.",
    "flask_restplus": "flask-restplus is abandoned. Use flask-restx instead.",
    "from django_rest_framework": "It's 'rest_framework' (djangorestframework), not 'django_rest_framework'.",
    "import fastapi_utils": "fastapi-utils exists but is unmaintained. Check if you need it or use FastAPI directly.",
    "from pydantic.v1": "pydantic.v1 compat shim only exists in Pydantic v2. Check your Pydantic version.",
    "import aiofiles_utils": "aiofiles_utils does not exist. Use aiofiles directly.",
    "from requests_toolbelt.multipart": "requests-toolbelt is real but check the exact import path.",
    "import sklearn_utils": "sklearn_utils does not exist. Use scikit-learn (sklearn) directly.",
    "from numpy_utils": "numpy_utils does not exist. Use numpy directly.",
    "import pandas_utils": "pandas_utils does not exist. Use pandas directly.",
    "from sqlalchemy.ext.declarative_base": "Wrong import path. Use: from sqlalchemy.orm import DeclarativeBase",
    "from typing_extensions import Protocol": "Protocol is in typing since Python 3.8. No need for typing_extensions.",
    "import loguru_config": "loguru_config does not exist. Configure loguru directly.",
    "from fastapi.responses import HTMLTemplate": "HTMLTemplate doesn't exist in FastAPI. Use HTMLResponse or Jinja2Templates.",
    "import uvicorn_extras": "uvicorn_extras does not exist. Use uvicorn directly.",
    "from celery_utils": "celery_utils does not exist. Use celery directly.",
    "import redis_utils": "redis_utils does not exist. Use redis-py directly.",
    "from httpx_auth": "httpx_auth is real but verify the exact import you need.",
    "import boto3_utils": "boto3_utils does not exist. Use boto3 directly.",
    "from aws_lambda_utils": "aws_lambda_utils does not exist. Use aws-lambda-powertools.",
}

# Packages that exist but are commonly confused
CONFUSABLE_PACKAGES = {
    r"import cv2$": "cv2 is correct but installed as 'opencv-python', not 'cv2'",
    r"from PIL import Image": "PIL is installed as 'Pillow', not 'PIL'",
    r"import sklearn$": "sklearn is installed as 'scikit-learn'",
    r"import bs4": "bs4 is installed as 'beautifulsoup4'",
    r"import yaml$": "yaml is installed as 'PyYAML'",
    r"import dotenv": "dotenv is installed as 'python-dotenv'",
    r"import jwt$": "jwt is installed as 'PyJWT'",
    r"import magic$": "magic is installed as 'python-magic'",
}

COMPILED_CONFUSABLE = [
    (re.compile(pattern, re.MULTILINE), msg)
    for pattern, msg in CONFUSABLE_PACKAGES.items()
]


def detect(file_path: str, code: str, diff_lines: set[int]) -> list[Finding]:
    """Detect hallucinated or broken package imports."""
    findings = []
    lines = code.splitlines()

    def line_in_diff(line_no: int) -> bool:
        return not diff_lines or line_no in diff_lines

    # Check hallucinated packages
    for pkg_pattern, message in HALLUCINATED_PACKAGES.items():
        pattern = re.compile(re.escape(pkg_pattern), re.MULTILINE | re.IGNORECASE)
        for match in pattern.finditer(code):
            line_no = code[:match.start()].count("\n") + 1
            if not line_in_diff(line_no):
                continue

            start = max(0, line_no - 2)
            end = min(len(lines), line_no + 1)

            findings.append(Finding(
                file=file_path,
                line=line_no,
                severity=Severity.CRITICAL,
                category=Category.DEPENDENCY,
                title=f"Hallucinated package: {pkg_pattern.split()[-1]}",
                explanation=message,
                suggestion="Check PyPI for the correct package name before installing.",
                confidence=0.90,
                code_snippet="\n".join(lines[max(0, line_no-2):min(len(lines), line_no+1)]),
            ))

    # Check confusable packages
    for pattern, message in COMPILED_CONFUSABLE:
        for match in pattern.finditer(code):
            line_no = code[:match.start()].count("\n") + 1
            if not line_in_diff(line_no):
                continue

            findings.append(Finding(
                file=file_path,
                line=line_no,
                severity=Severity.MEDIUM,
                category=Category.DEPENDENCY,
                title=f"Package install name differs from import name",
                explanation=message,
                suggestion="Ensure requirements.txt or pyproject.toml uses the correct install name.",
                confidence=0.85,
                code_snippet=match.group(0),
            ))

    return findings
