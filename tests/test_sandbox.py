"""Sandbox: SQL runs in a locked in-memory SQLite database; Python is only parsed."""

import sys
import time

import pytest

from sandbox import SQL_TIME_LIMIT_SECONDS, check_python_syntax, run_sql_sandbox, split_sql_statements


def test_split_handles_semicolons_in_strings_and_missing_final_semicolon():
    sql = "INSERT INTO t VALUES ('a;b');\nSELECT ';' AS x;\nSELECT 1"
    assert split_sql_statements(sql) == ["INSERT INTO t VALUES ('a;b');", "SELECT ';' AS x;", "SELECT 1;"]


def test_split_ignores_trailing_comment():
    assert split_sql_statements("SELECT 1;\n-- just a comment\n") == ["SELECT 1;"]


def test_runs_sql_and_returns_rows():
    run = run_sql_sandbox("CREATE TABLE t (x INT);\nINSERT INTO t VALUES (1), (2);\nSELECT x FROM t ORDER BY x;")
    assert run["errors"] == 0
    assert run["steps"][-1]["rows"] == [[1], [2]]


@pytest.mark.parametrize("sql", [
    "ATTACH DATABASE 'stolen.db' AS s;",
    "SELECT load_extension('evil');",
    "VACUUM INTO 'copy.db';",
])
def test_file_access_is_blocked(sql, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    run = run_sql_sandbox(sql)
    assert run["errors"] == 1
    assert "blocked" in run["steps"][0]["error"].lower() or "not authorized" in run["steps"][0]["error"].lower()
    assert list(tmp_path.iterdir()) == []  # nothing was written to disk


def test_endless_recursive_query_is_stopped():
    started = time.monotonic()
    run = run_sql_sandbox("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c;")
    elapsed = time.monotonic() - started
    assert run["errors"] == 1
    assert run["steps"][0]["error"].startswith("Stopped")
    assert elapsed < SQL_TIME_LIMIT_SECONDS + 3


@pytest.mark.skipif(sys.version_info < (3, 11), reason="Connection.setlimit() needs Python 3.11+")
def test_huge_blob_is_blocked():
    run = run_sql_sandbox("SELECT randomblob(50000000);")
    assert run["errors"] == 1
    assert run["steps"][0]["error"] == "Blocked by the sandbox: result too large."


def test_python_syntax_check_good_code():
    assert check_python_syntax("def f(x):\n    return x * 2\n") == {"ok": True, "line": None, "error": ""}


def test_python_syntax_check_bad_code_is_not_executed():
    result = check_python_syntax("import os\nos.remove('important')\nif x = 1:\n    pass\n")
    assert result["ok"] is False
    assert result["line"] == 3
