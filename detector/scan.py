#!/usr/bin/env python3
"""
PHP RCE/Webshell Indicator Scanner (Defensive)

Read-only static scanner for suspicious PHP patterns.
For authorized security audits and educational use only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Dict, Any

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

RULES = [
    {
        "id": "PHP_EXEC_FUNCTION",
        "severity": "high",
        "description": "Potential command execution function",
        "pattern": re.compile(r"\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(", re.I),
    },
    {
        "id": "PHP_DYNAMIC_EVAL",
        "severity": "critical",
        "description": "Dynamic code execution primitive (eval/assert/create_function)",
        "pattern": re.compile(r"\b(eval|assert|create_function)\s*\(", re.I),
    },
    {
        "id": "PHP_USER_INPUT",
        "severity": "medium",
        "description": "User-controlled superglobal reference",
        "pattern": re.compile(r"\$_(GET|POST|REQUEST|COOKIE|FILES)\b", re.I),
    },
    {
        "id": "PHP_OBFUSCATION",
        "severity": "high",
        "description": "Obfuscation/decoding function often used to hide payloads",
        "pattern": re.compile(r"\b(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode|urldecode)\s*\(", re.I),
    },
    {
        "id": "PHP_STRING_CHR_CHAIN",
        "severity": "medium",
        "description": "chr() chain indicator (possible string obfuscation)",
        "pattern": re.compile(r"(?:\bchr\s*\(\s*\d+\s*\)\s*\.\s*){3,}\bchr\s*\(\s*\d+\s*\)", re.I),
    },
    {
        "id": "PHP_PREG_REPLACE_E",
        "severity": "critical",
        "description": "preg_replace with /e modifier (code execution risk in legacy PHP)",
        "pattern": re.compile(r"preg_replace\s*\(\s*(['\"]).*?e[a-z]*\1", re.I),
    },
    {
        "id": "PHP_INCLUDE_USER_INPUT",
        "severity": "high",
        "description": "Dynamic include/require with variable/superglobal (possible LFI/RCE chain)",
        "pattern": re.compile(r"\b(include|include_once|require|require_once)\s*\(\s*(\$_(GET|POST|REQUEST|COOKIE)|\$[a-zA-Z_])", re.I),
    },
    {
        "id": "PHP_BACKTICKS",
        "severity": "high",
        "description": "Backtick execution operator",
        "pattern": re.compile(r"`[^`\n]{1,200}`"),
    },
    {
        "id": "PHP_LONG_BASE64_BLOB",
        "severity": "medium",
        "description": "Long base64-like blob (possible encoded payload)",
        "pattern": re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])"),
    },
]

SUSPICIOUS_NAMES = re.compile(r"(shell|wso|c99|r57|b374k|cmd|backdoor|webshell)", re.I)
PHP_LIKE_EXTS = {".php", ".phtml", ".php3", ".php4", ".php5", ".phar", ".inc"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    description: str
    file: str
    line: int
    excerpt: str


def is_probably_binary(data: bytes) -> bool:
    if b"\x00" in data:
        return True
    sample = data[:1024]
    if not sample:
        return False
    text_chars = bytearray({7, 8, 9, 10, 12, 13, 27} | set(range(0x20, 0x7F)) | set(range(0x80, 0x100)))
    nontext = sum(b not in text_chars for b in sample)
    return nontext / len(sample) > 0.30


def should_scan(path: Path, include_all: bool) -> bool:
    if path.name.startswith('.') and path.name not in {'.htaccess'}:
        # still scan hidden files, but caller can decide; we keep them
        pass
    if include_all:
        return True
    return path.suffix.lower() in PHP_LIKE_EXTS or path.name.lower() in {'.htaccess'}


def iter_files(root: Path, excludes: List[str], max_size_kb: int, include_all: bool) -> List[Path]:
    out = []
    for p in root.rglob('*'):
        if not p.is_file():
            continue
        rel = str(p.relative_to(root))
        if any(Path(rel).match(ex) or p.match(ex) for ex in excludes):
            continue
        try:
            if p.stat().st_size > max_size_kb * 1024:
                continue
        except OSError:
            continue
        if should_scan(p, include_all):
            out.append(p)
    return out


def scan_file(path: Path, root: Path) -> List[Finding]:
    findings: List[Finding] = []
    try:
        data = path.read_bytes()
    except OSError:
        return findings
    if is_probably_binary(data):
        return findings

    text = data.decode('utf-8', errors='replace')
    lines = text.splitlines()
    rel = str(path.relative_to(root))

    # Filename heuristic
    if SUSPICIOUS_NAMES.search(path.name):
        findings.append(Finding(
            rule_id="SUSPICIOUS_FILENAME",
            severity="medium",
            description="Filename contains a common webshell-related keyword",
            file=rel,
            line=1,
            excerpt=path.name,
        ))

    for i, line in enumerate(lines, start=1):
        # Skip very long minified lines excerpting
        excerpt = line.strip()
        if len(excerpt) > 180:
            excerpt = excerpt[:177] + '...'
        for rule in RULES:
            if rule["pattern"].search(line):
                findings.append(Finding(
                    rule_id=rule["id"],
                    severity=rule["severity"],
                    description=rule["description"],
                    file=rel,
                    line=i,
                    excerpt=excerpt,
                ))

    # Correlation boost: input + exec/eval in same file
    rule_ids = {f.rule_id for f in findings}
    if "PHP_USER_INPUT" in rule_ids and ("PHP_EXEC_FUNCTION" in rule_ids or "PHP_DYNAMIC_EVAL" in rule_ids):
        findings.append(Finding(
            rule_id="CORRELATED_INPUT_AND_EXEC",
            severity="critical",
            description="File contains both user input and dynamic execution/command functions (high-risk combination)",
            file=rel,
            line=1,
            excerpt="Correlation: user input + execution sink found in same file",
        ))

    return findings


def summarize(findings: List[Finding]) -> Dict[str, Any]:
    by_sev: Dict[str, int] = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    by_rule: Dict[str, int] = {}
    files = set()
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
        files.add(f.file)
    max_sev = "none"
    for sev in ["critical", "high", "medium", "low"]:
        if by_sev.get(sev):
            max_sev = sev
            break
    return {
        "total_findings": len(findings),
        "affected_files": len(files),
        "max_severity": max_sev,
        "by_severity": by_sev,
        "by_rule": by_rule,
    }


def print_human(findings: List[Finding], summary: Dict[str, Any], root: Path) -> None:
    print(f"PHP RCE/Webshell Indicator Scan")
    print(f"Target: {root}")
    print("=" * 60)
    if not findings:
        print("No suspicious indicators found.")
        return
    for f in findings:
        print(f"[{f.severity.upper()}] {f.rule_id} - {f.file}:{f.line}")
        print(f"  {f.description}")
        print(f"  > {f.excerpt}")
    print("=" * 60)
    print("Summary:")
    print(f"  Total findings : {summary['total_findings']}")
    print(f"  Affected files : {summary['affected_files']}")
    print(f"  Max severity   : {summary['max_severity']}")
    print(f"  By severity    : {summary['by_severity']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Defensive scanner for suspicious PHP webshell/RCE indicators.")
    parser.add_argument('--path', required=True, help='Directory to scan')
    parser.add_argument('--json', action='store_true', help='Output JSON report')
    parser.add_argument('--fail-on', choices=['low', 'medium', 'high', 'critical'], help='Exit code 2 if findings meet/exceed this severity')
    parser.add_argument('--exclude', action='append', default=[], help='Glob pattern to exclude (repeatable)')
    parser.add_argument('--max-size-kb', type=int, default=1024, help='Max file size to scan in KB (default: 1024)')
    parser.add_argument('--all-files', action='store_true', help='Scan all text files, not only PHP-like extensions')
    args = parser.parse_args()

    root = Path(args.path).resolve()
    if not root.exists() or not root.is_dir():
        print(f"Error: path not found or not a directory: {root}")
        return 1

    files = iter_files(root, args.exclude, args.max_size_kb, args.all_files)
    findings: List[Finding] = []
    for p in files:
        findings.extend(scan_file(p, root))

    # Sort by severity then file/line
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line))
    summary = summarize(findings)

    report = {
        "tool": "php-rce-defense-lab/scanner",
        "root": str(root),
        "scanned_files": len(files),
        "summary": summary,
        "findings": [asdict(f) for f in findings],
    }

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print_human(findings, summary, root)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        hit = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)
        if hit:
            return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
