"""SARIF 2.1.0 export."""

import json

from report_export import SARIF_VERSION, to_sarif

RESULT = {
    "bugs": [
        {"title": "Off-by-one loop", "severity": "Medium", "bug_type": "Logical", "line": "12-14",
         "description": "Skips the first item.", "fix": "Start at 0."},
        {"title": "Division by zero", "severity": "Critical", "bug_type": "Runtime", "line": "N/A",
         "description": "Empty list.", "fix": "Check length."},
    ],
    "security_issues": [
        {"title": "SQL injection", "severity": "High", "line": "8", "description": "f-string query.",
         "why_it_matters": "Attackers can read the database.", "fix": "Use parameters."},
        {"title": "Off-by-one loop", "severity": "Low", "line": "Line 3", "description": "Same title twice.",
         "why_it_matters": "-", "fix": "-"},
    ],
}


def test_valid_sarif_structure():
    sarif = to_sarif(RESULT, "Python", "submitted_code.py")
    json.dumps(sarif)  # serialisable
    assert sarif["version"] == SARIF_VERSION == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "CodeGuardian AI"
    assert [r["name"] for r in driver["rules"]] == ["Off-by-one loop", "Division by zero", "SQL injection"]
    assert len({r["id"] for r in driver["rules"]}) == 3          # one rule per distinct title
    assert len(run["results"]) == 4                              # one result per finding
    for res in run["results"]:
        assert driver["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["message"]["text"]
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "submitted_code.py"
        assert res["properties"]["category"] in {"bug", "security"}


def test_severity_to_level_mapping():
    results = to_sarif(RESULT, "Python", "a.py")["runs"][0]["results"]
    assert [(r["properties"]["severity"], r["level"]) for r in results] == [
        ("Medium", "warning"), ("Critical", "error"), ("High", "error"), ("Low", "note")]


def test_line_numbers_and_na():
    results = to_sarif(RESULT, "Python", "a.py")["runs"][0]["results"]
    regions = [r["locations"][0]["physicalLocation"].get("region") for r in results]
    assert regions == [{"startLine": 12}, None, {"startLine": 8}, {"startLine": 3}]


def test_empty_result_is_still_valid():
    sarif = to_sarif({"bugs": [], "security_issues": []}, "CSS", "style.css")
    assert sarif["runs"][0]["results"] == [] and sarif["runs"][0]["tool"]["driver"]["rules"] == []
