"""
report_export.py - Exports a CodeGuardian analysis as SARIF 2.1.0.

SARIF (Static Analysis Results Interchange Format) is the standard format used by GitHub code
scanning, VS Code's SARIF Viewer and many CI tools. Upload the file with the
`github/codeql-action/upload-sarif` action and the AI's findings appear as code-scanning alerts.
"""

import re

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_URI = "https://github.com/drukhz/codegurdian.ai"

SEVERITY_TO_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}


def _rule_id(title: str, used: dict) -> str:
    """'SQL Injection in get_user()' -> 'CG-sql-injection-in-get-user' (unique per distinct title)."""
    if title in used:
        return used[title]
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60] or "finding"
    rule_id, n = f"CG-{slug}", 2
    while rule_id in used.values():
        rule_id, n = f"CG-{slug}-{n}", n + 1
    used[title] = rule_id
    return rule_id


def _start_line(line_field) -> int | None:
    """'12' -> 12, '12-14' -> 12, 'Line 7' -> 7, 'N/A' -> None."""
    match = re.search(r"\d+", str(line_field or ""))
    if not match:
        return None
    number = int(match.group())
    return number if number >= 1 else None


def to_sarif(result: dict, language: str, file_name: str) -> dict:
    """Converts the bugs and security issues of one analysis into a SARIF 2.1.0 log (a dict).
    Each bug and each security issue becomes one result; each distinct title becomes one rule."""
    findings = ([(item, "bug") for item in result.get("bugs", [])]
                + [(item, "security") for item in result.get("security_issues", [])])

    used_ids: dict[str, str] = {}
    rules, rule_index, results = [], {}, []
    for item, category in findings:
        title = str(item.get("title") or "Finding")
        rule_id = _rule_id(title, used_ids)
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            rules.append({
                "id": rule_id,
                "name": title,
                "shortDescription": {"text": title},
                "properties": {"category": category},
            })

        severity = item.get("severity", "Medium")
        parts = [str(item.get("description", "")).strip()]
        if item.get("why_it_matters"):
            parts.append(f"Why it matters: {item['why_it_matters']}")
        if item.get("fix"):
            parts.append(f"Fix: {item['fix']}")

        location = {"physicalLocation": {"artifactLocation": {"uri": file_name}}}
        start = _start_line(item.get("line"))
        if start is not None:
            location["physicalLocation"]["region"] = {"startLine": start}

        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": SEVERITY_TO_LEVEL.get(severity, "warning"),
            "message": {"text": " ".join(p for p in parts if p) or title},
            "locations": [location],
            "properties": {"severity": severity, "category": category},
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": "CodeGuardian AI",
                "informationUri": TOOL_URI,
                "rules": rules,
            }},
            "results": results,
            "properties": {
                "language": language,
                "note": "AI-generated findings (Google Gemini). Review before acting on them.",
            },
        }],
    }
