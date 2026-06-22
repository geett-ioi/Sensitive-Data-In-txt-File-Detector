"""
scanner.py

This file contains the detection logic for the Sensitive Data Exposure Detector Pro.

It reads a text file, scans each line for sensitive data, scores the findings,
and returns everything to the GUI.
"""

import re
from collections import defaultdict
from pathlib import Path
from datetime import datetime

PATTERNS = [
    {
        "name": "Email Address",
        "pattern": re.compile(r"\b[\w\.-]+@[\w\.-]+\.\w+\b"),
        "score": 2,
    },
    {
        "name": "Phone Number",
        "pattern": re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?)?\d{3,4}[-.\s]?\d{4}\b"),
        "score": 3,
    },
    {
        "name": "Credit Card-like Number",
        "pattern": re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "score": 5,
    },
    {
        "name": "API Key / Secret Key",
        "pattern": re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?key)\b\s*[:=]\s*['\"]?[\w\-]{8,}['\"]?"),
        "score": 5,
    },
    {
        "name": "Password Assignment",
        "pattern": re.compile(r"(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*['\"]?.{4,}"),
        "score": 4,
    },
    {
        "name": "JWT Token",
        "pattern": re.compile(r"\beyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9._-]+\.[a-zA-Z0-9._-]+\b"),
        "score": 5,
    },
    {
        "name": "Possible SSN / ID Number",
        "pattern": re.compile(r"\b\d{3}[- ]?\d{2}[- ]?\d{4}\b"),
        "score": 4,
    },
    {
        "name": "Bearer Token",
        "pattern": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-_\.=]+"),
        "score": 4,
    },
    {
        "name": "URL",
        "pattern": re.compile(r"https?://[^\s]+"),
        "score": 1,
    },
]


def scan_file(file_path: Path):
    if not file_path.exists():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    findings = []
    lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()

    for line_num, line in enumerate(lines, start=1):
        for item in PATTERNS:
            matches = item["pattern"].findall(line)
            if matches:
                for match in matches:
                    findings.append({
                        "line_number": line_num,
                        "category": item["name"],
                        "match": match if isinstance(match, str) else str(match),
                        "score": item["score"],
                        "line": line.strip(),
                    })

    return findings


def summarize_findings(findings):
    category_counts = defaultdict(int)
    total_score = 0

    for finding in findings:
        category_counts[finding["category"]] += 1
        total_score += finding["score"]

    return category_counts, total_score


def risk_level(total_score):
    if total_score >= 20:
        return "HIGH"
    if total_score >= 8:
        return "MEDIUM"
    if total_score > 0:
        return "LOW"
    return "NONE"


def scan_and_summarize(file_path: Path):
    findings = scan_file(file_path)
    categories, total_score = summarize_findings(findings)

    return {
        "findings": findings,
        "category_counts": dict(categories),
        "total_score": total_score,
        "risk_level": risk_level(total_score),
        "generated_at": datetime.now().isoformat(timespec="seconds"),
    }