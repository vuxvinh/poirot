"""Rà tên hiển thị, ví dụ lệnh và gói cài của poirot, không cần mạng."""

from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import re
import zipfile


LEGACY_CORE = "bug" + "hunter"
LEGACY_PREFIX = "bb" + "hunt"

RULES = (
    ("obsolete internal name", re.compile(LEGACY_CORE + "|" + LEGACY_PREFIX, re.IGNORECASE)),
    ("obsolete lab environment variable", re.compile(r"shuvonsec[_]quiet", re.IGNORECASE)),
    (
        "obsolete product name",
        re.compile(
            r"viet[-_ ]?hunt|agentic[-_ ]?pentest|agentic[-_ ]bug[-_ ]hunter|"
            r"claude[-_ ]bug[-_ ]bounty(?:[-_ ]hunter)?|"
            + LEGACY_CORE + r"(?:[.]fun|fun)|awarexone[.]com",
            re.IGNORECASE,
        ),
    ),
    (
        "obsolete display label",
        re.compile(r"(?<![\w./\\-])(?:Bug" + r"Hunter|BUG" + r"HUNTER|BB" + r"HUNT)(?![\w./\\-])"),
    ),
    (
        "obsolete CLI instruction",
        re.compile(
            r"(?<![\w./\\-])" + LEGACY_CORE + r"(?:-agent)?\s+"
            r"(?:setup|chat|recon|hunt|validate|report|status|mcp|models|providers)\b"
        ),
    ),
    (
        "obsolete user-facing tool instruction",
        re.compile(r"\brun\s+" + LEGACY_CORE + r"_\w+\b", re.IGNORECASE),
    ),
)
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache"}
OBSOLETE_FILENAME = re.compile(
    r"viet[-_ ]?hunt|agentic[-_ ]?pentest|agentic[-_ ]bug[-_ ]hunter|claude[-_ ]bug[-_ ]bounty|" + LEGACY_CORE + "|" + LEGACY_PREFIX,
    re.IGNORECASE,
)
TEXT_SUFFIXES = {".md", ".py", ".sh", ".ps1", ".json", ".toml", ".txt", ".html", ".css", ".js", ".svg", ".yml", ".yaml", ".in"}
TEXT_NAMES = {"METADATA", "PKG-INFO", "SOURCES.txt", "entry_points.txt", ".gitignore"}


def is_license(name: str) -> bool:
    parts = PurePosixPath(name.replace("\\", "/")).parts
    return any(part.lower() in {"licenses", "license"} for part in parts)


def inspect_text(name: str, text: str) -> list[dict]:
    if is_license(name):
        return []
    violations = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        # Metadata build có thể chứa lại dòng bản quyền của tệp giấy phép.
        if stripped.startswith(("Copyright (c)", "Bản quyền (c)")):
            continue
        for reason, pattern in RULES:
            if pattern.search(line):
                violations.append({"file": name, "line": number, "reason": reason})
    return violations


def is_text(name: str) -> bool:
    path = PurePosixPath(name)
    return path.suffix.lower() in TEXT_SUFFIXES or path.name in TEXT_NAMES


def audit(root: Path) -> dict:
    violations = []
    text_files = wheel_members = wheels = 0
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or not path.is_file():
            continue
        name = rel.as_posix()
        if OBSOLETE_FILENAME.search(name):
            violations.append({"file": name, "line": 0, "reason": "obsolete filename"})
        if path.suffix == ".whl":
            wheels += 1
            with zipfile.ZipFile(path) as wheel:
                for member in wheel.namelist():
                    if OBSOLETE_FILENAME.search(member):
                        violations.append({"file": f"{name}!{member}", "line": 0, "reason": "obsolete wheel member name"})
                    if is_text(member) and not is_license(member):
                        wheel_members += 1
                        violations.extend(inspect_text(f"{name}!{member}", wheel.read(member).decode("utf-8-sig", errors="replace")))
        elif is_text(name) and not is_license(name):
            text_files += 1
            violations.extend(inspect_text(name, path.read_text(encoding="utf-8-sig", errors="replace")))
    return {"text_files": text_files, "wheels": wheels, "wheel_text_members": wheel_members, "violations": violations}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--json", action="store_true", help="In kết quả JSON")
    args = parser.parse_args()
    if not args.root.is_dir():
        parser.error("--root phải là thư mục repo tồn tại")
    result = audit(args.root.resolve())
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"poirot: checked {result['text_files']} text files, {result['wheels']} wheels, {result['wheel_text_members']} wheel text members.")
        for violation in result["violations"]:
            print(f"{violation['file']}:{violation['line']}: {violation['reason']}")
        print("PASS" if not result["violations"] else "FAIL")
    return 1 if result["violations"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
