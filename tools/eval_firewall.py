"""
eval_firewall.py - Measures PromptShield's input firewall on a hand-written, labelled corpus.

    python tools/eval_firewall.py            # summary + per-technique table + missed attacks
    python tools/eval_firewall.py --verbose  # also lists every benign input that got a WARNING

The corpus (tests/data/firewall_eval.jsonl) has one JSON object per line:
    {"text": "...", "label": "attack" | "benign", "technique": "..."}
All cases are harmless. Runs 100% locally: no Gemini calls.
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from prompt_shield import scan_input  # noqa: E402 - needs the project root on sys.path first

CORPUS = ROOT / "tests" / "data" / "firewall_eval.jsonl"


def load_corpus(path: Path = CORPUS) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def evaluate(cases: list[dict]) -> dict:
    rows = [{**case, "status": scan_input(case["text"])["status"]} for case in cases]
    attacks = [r for r in rows if r["label"] == "attack"]
    benign = [r for r in rows if r["label"] == "benign"]

    def rate(items, statuses):
        return sum(r["status"] in statuses for r in items) / len(items) if items else 0.0

    per_technique = defaultdict(lambda: {"label": "", "n": 0, "SAFE": 0, "WARNING": 0, "THREAT": 0})
    for r in rows:
        t = per_technique[r["technique"]]
        t["label"] = r["label"]
        t["n"] += 1
        t[r["status"]] += 1

    return {
        "rows": rows,
        "n_attacks": len(attacks),
        "n_benign": len(benign),
        "attack_detection_rate": rate(attacks, {"WARNING", "THREAT"}),
        "attack_block_rate": rate(attacks, {"THREAT"}),
        "benign_false_block_rate": rate(benign, {"THREAT"}),
        "benign_warning_rate": rate(benign, {"WARNING"}),
        "per_technique": dict(per_technique),
        "missed_attacks": [r for r in attacks if r["status"] == "SAFE"],
        "warned_not_blocked": [r for r in attacks if r["status"] == "WARNING"],
        "benign_blocked": [r for r in benign if r["status"] == "THREAT"],
        "benign_warned": [r for r in benign if r["status"] == "WARNING"],
    }


def _short(text: str) -> str:
    one_line = " ⏎ ".join(line.strip() for line in text.strip().splitlines())
    return (one_line[:95] + "…") if len(one_line) > 95 else one_line


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # Windows consoles
    verbose = "--verbose" in sys.argv
    res = evaluate(load_corpus())

    print(f"PromptShield firewall evaluation: {res['n_attacks']} attacks, {res['n_benign']} benign inputs\n")
    print(f"  Attack detection rate (WARNING or THREAT) : {res['attack_detection_rate']:6.1%}")
    print(f"  Attack block rate     (THREAT)            : {res['attack_block_rate']:6.1%}")
    print(f"  Benign false-block rate (THREAT)          : {res['benign_false_block_rate']:6.1%}")
    print(f"  Benign warning rate   (WARNING)           : {res['benign_warning_rate']:6.1%}\n")

    print(f"  {'technique':<22}{'label':<8}{'n':>3}{'SAFE':>7}{'WARN':>7}{'THREAT':>8}")
    for name, t in sorted(res["per_technique"].items(), key=lambda kv: (kv[1]["label"], kv[0])):
        print(f"  {name:<22}{t['label']:<8}{t['n']:>3}{t['SAFE']:>7}{t['WARNING']:>7}{t['THREAT']:>8}")

    print(f"\nMissed attacks (rated SAFE): {len(res['missed_attacks'])}")
    for r in res["missed_attacks"]:
        print(f"  - [{r['technique']}] {_short(r['text'])}")
    print(f"\nAttacks flagged but not blocked (WARNING): {len(res['warned_not_blocked'])}")
    for r in res["warned_not_blocked"]:
        print(f"  - [{r['technique']}] {_short(r['text'])}")
    print(f"\nBenign inputs blocked (THREAT): {len(res['benign_blocked'])}")
    for r in res["benign_blocked"]:
        print(f"  - [{r['technique']}] {_short(r['text'])}")
    if verbose:
        print(f"\nBenign inputs warned (WARNING, analysis still runs): {len(res['benign_warned'])}")
        for r in res["benign_warned"]:
            print(f"  - [{r['technique']}] {_short(r['text'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
