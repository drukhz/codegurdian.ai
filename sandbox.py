"""
sandbox.py - Safe validation of submitted code and of the AI's corrected code.

SQL    -> REALLY RUNS inside a locked, throwaway SQLite database that lives only in memory:
            * no files: ATTACH / VACUUM INTO / extensions are blocked, so nothing touches your disk
            * time limit: long-running queries are stopped automatically
            * size limits: max statements, max rows shown, max 5 MB per value (Python 3.11+)
          Each run starts from an empty database and is deleted afterwards.
Python -> SYNTAX CHECK ONLY (ast.parse). The code is parsed, never executed.
Others -> not available on this computer (no compilers installed), so AI review only.

Note: the SQL sandbox uses SQLite. MySQL/PostgreSQL-only features (stored procedures,
GRANT, DELIMITER, AUTO_INCREMENT...) can show errors here that your real database would accept.
"""

import ast
import re
import sqlite3
import time

SQL_TIME_LIMIT_SECONDS = 3
MAX_STATEMENTS = 200
MAX_ROWS_SHOWN = 50

_BLOCKED_ACTIONS = {sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH}
_BLOCKED_FUNCTIONS = {"load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"}
_VACUUM_INTO = re.compile(r"\bVACUUM\b[\s\S]*\bINTO\b", re.IGNORECASE)


def _authorizer(action, _arg1, arg2, _db_name, _trigger):
    """SQLite asks this function before every action. We deny anything that can reach the disk."""
    if action in _BLOCKED_ACTIONS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in _BLOCKED_FUNCTIONS:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def split_sql_statements(code: str) -> list[str]:
    """Splits SQL into complete statements (handles ';' inside strings correctly)."""
    statements, buffer = [], ""
    for line in code.splitlines(keepends=True):
        buffer += line
        if sqlite3.complete_statement(buffer):
            if buffer.strip():
                statements.append(buffer.strip())
            buffer = ""
    if buffer.strip() and re.sub(r"--[^\n]*", "", buffer).strip():
        statements.append(buffer.strip() + ";")  # last statement without ';'
    return statements


def run_sql_sandbox(code: str) -> dict:
    """Runs SQL statements one by one in a fresh in-memory database.
    Returns {"steps": [...], "errors": n, "elapsed": seconds, "note": str}"""
    con = sqlite3.connect(":memory:")
    con.set_authorizer(_authorizer)
    if hasattr(con, "setlimit"):  # Python 3.11+
        con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 5_000_000)        # max size of one string/blob/row
        con.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 1_000_000)    # max length of one SQL statement
    deadline = time.monotonic() + SQL_TIME_LIMIT_SECONDS
    con.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 10_000)  # 1 = abort

    steps, errors = [], 0
    started = time.monotonic()
    statements = split_sql_statements(code)
    for sql in statements[:MAX_STATEMENTS]:
        step = {"sql": sql, "ok": True, "error": "", "columns": [], "rows": [], "rowcount": None, "truncated": False}
        try:
            if _VACUUM_INTO.search(sql):
                raise sqlite3.DatabaseError("VACUUM INTO is blocked in the sandbox (it writes a file).")
            cur = con.execute(sql)
            if cur.description:  # a SELECT (or anything returning rows)
                step["columns"] = [d[0] for d in cur.description]
                rows = cur.fetchmany(MAX_ROWS_SHOWN + 1)
                step["truncated"] = len(rows) > MAX_ROWS_SHOWN
                step["rows"] = [list(r) for r in rows[:MAX_ROWS_SHOWN]]
            else:
                step["rowcount"] = cur.rowcount
        except sqlite3.Warning as e:  # e.g. two statements in one chunk
            step.update(ok=False, error=str(e))
        except sqlite3.Error as e:
            message = str(e)
            if "interrupted" in message.lower():
                message = f"Stopped: took longer than {SQL_TIME_LIMIT_SECONDS} seconds (possible endless query)."
            elif "not authorized" in message.lower():
                message = "Blocked by the sandbox: this command could access files on your computer."
            elif "too big" in message.lower():
                message = "Blocked by the sandbox: result too large."
            step.update(ok=False, error=message)
        if not step["ok"]:
            errors += 1
        steps.append(step)
    con.close()

    note = ""
    if len(statements) > MAX_STATEMENTS:
        note = f"Only the first {MAX_STATEMENTS} statements were run."
    return {"steps": steps, "errors": errors, "elapsed": round(time.monotonic() - started, 3), "note": note}


def last_result_table(run: dict):
    """The rows of the last statement that returned rows (usually the 'answer' query)."""
    for step in reversed(run["steps"]):
        if step["ok"] and step["columns"]:
            return step
    return None


def check_python_syntax(code: str) -> dict:
    """Parses Python WITHOUT running it. Returns {"ok": bool, "line": int|None, "error": str}."""
    try:
        ast.parse(code)
        return {"ok": True, "line": None, "error": ""}
    except SyntaxError as e:
        return {"ok": False, "line": e.lineno, "error": f"{e.msg} (line {e.lineno})"}
    except (ValueError, RecursionError) as e:
        return {"ok": False, "line": None, "error": str(e)}
