"""Build and run Agensi marketplace preflight validation on agentflow-marketplace ZIP."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path


PACKAGE_NAME = "agentflow-marketplace"
VERSION = "1.0.0"
MAX_ZIP_BYTES = 50 * 1024 * 1024

REQUIRED_FILES = (
    "SKILL.md",
    "README.md",
    "LICENSE.txt",
    "pyproject.toml",
    "policies/default_enterprise.json",
    "policies/strict_finance.json",
    "src/agentflow/__init__.py",
    "src/agentflow/cli.py",
    "src/agentflow/engine.py",
    "src/agentflow/bundled_policies/default_enterprise.json",
    "src/agentflow/bundled_policies/strict_finance.json",
)

ALLOWED_EXTENSIONS = {".md", ".py", ".json", ".toml", ".txt"}
EXCLUDED_DIRS = {"__pycache__", ".pytest_cache", "dist", "build", ".venv", ".git", "node_modules"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo", ".db", ".sqlite", ".log", ".zip", ".exe", ".dll", ".so", ".dylib"}
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"UIPATH_CLIENT_SECRET\s*=\s*['\"]?[A-Za-z0-9!@#$%^&*_-]{10,}"),
)
_SKILL_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")


def should_include(rel_path: Path) -> bool:
    if any(part in EXCLUDED_DIRS or part.endswith(".egg-info") for part in rel_path.parts):
        return False
    if rel_path.name.startswith(".env") or rel_path.name == ".gitignore":
        return False
    if rel_path.suffix.lower() in EXCLUDED_SUFFIXES:
        return False
    return True


def validate_skill_frontmatter(skill_md: Path) -> None:
    text = skill_md.read_text(encoding="utf-8")
    match = re.match(r"^---\r?\n([\s\S]*?)\r?\n---\r?\n", text)
    if not match:
        raise RuntimeError("SKILL.md must begin with valid YAML frontmatter enclosed in --- delimiters.")
    fm = match.group(1)
    name_m = re.search(r"^name:\s*(.+)$", fm, re.MULTILINE)
    if not name_m:
        raise RuntimeError("SKILL.md frontmatter missing required 'name' field.")
    skill_name = name_m.group(1).strip().strip("\"'")
    if len(skill_name) > 64 or not _SKILL_NAME_RE.match(skill_name):
        raise RuntimeError(
            f"SKILL.md 'name' ({skill_name!r}) violates Agensi rule (max 64 lowercase ASCII/hyphen chars)."
        )
    if "description:" not in fm:
        raise RuntimeError("SKILL.md frontmatter missing required 'description' field.")


def build_zip(root: Path | None = None) -> Path:
    pkg_root = (root or Path(__file__).resolve().parents[1]).resolve()
    validate_skill_frontmatter(pkg_root / "SKILL.md")

    dist_dir = pkg_root / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dist_dir / f"{PACKAGE_NAME}-{VERSION}.zip"

    included: list[str] = []
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(pkg_root.rglob("*")):
            if not file_path.is_file():
                continue
            rel = file_path.relative_to(pkg_root)
            if not should_include(rel):
                continue

            if not rel.suffix or rel.suffix.lower() not in ALLOWED_EXTENSIONS:
                raise RuntimeError(
                    f"File '{rel.as_posix()}' lacks an Agensi-allowed explicit text/code extension: {ALLOWED_EXTENSIONS}"
                )

            text = file_path.read_text(encoding="utf-8", errors="ignore")
            for pat in SECRET_PATTERNS:
                if pat.search(text):
                    raise RuntimeError(f"Secret-like pattern matched in {rel.as_posix()}; aborting package build.")

            arcname = f"{PACKAGE_NAME}/{rel.as_posix()}"
            zf.write(file_path, arcname=arcname)
            included.append(rel.as_posix())

    for req in REQUIRED_FILES:
        if req not in included:
            raise RuntimeError(f"Required package file missing from archive: {req}")

    for policy_name in ("default_enterprise.json", "strict_finance.json"):
        top_bytes = (pkg_root / "policies" / policy_name).read_bytes()
        bundled_bytes = (pkg_root / "src" / "agentflow" / "bundled_policies" / policy_name).read_bytes()
        if top_bytes != bundled_bytes:
            raise RuntimeError(f"Policy sync mismatch between policies/{policy_name} and bundled_policies/{policy_name}")

    size_bytes = zip_path.stat().st_size
    if size_bytes > MAX_ZIP_BYTES:
        raise RuntimeError(f"ZIP exceeds 50 MB Agensi limit ({size_bytes} bytes).")

    print(f"Built {zip_path} ({len(included)} files, {size_bytes} bytes)")
    return zip_path


if __name__ == "__main__":
    build_zip()
