#!/usr/bin/env python3
"""TrustGate-MCP Round 3 evidence consolidation.

Reads existing evaluation files only.
Does not run models, alter the frozen gateway, or export documents.
"""

import csv
import hashlib
import json
import subprocess
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ACTIVE = Path.home() / "Desktop" / "trustgate-mcp"
FROZEN = Path.home() / "Desktop" / "trustgate-mcp-frozen"
ROUND3 = ACTIVE / "results" / "round3"
OUTPUT = ROUND3 / "final_report"
OUTPUT.mkdir(parents=True, exist_ok=True)

INPUTS = {
    "step56": FROZEN / "results" /
        "step56_enforcement_20261123_223222.csv",
    "step63": FROZEN / "results" /
        "step63_gateway_20261123_223121.csv",
    "step65": ROUND3 / "step65_exact_exposure.csv",
    "step73": FROZEN / "results" /
        "step73_paired_intent_20261123_224722.csv",
}

def truth(value):
    return str(value).strip().lower() in ("true", "1", "yes")

def read_csv(path):
    with path.open(newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def git_value(*args):
    result = subprocess.run(
        ["git", "-C", str(FROZEN), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else None

def percent(n, d):
    return round(100 * n / d, 2) if d else None

def summarize_passes(rows):
    values = [
        truth(r["passed"]) for r in rows
        if "passed" in r
    ]
    return {
        "checks": len(values),
        "passed": sum(values),
        "failed": len(values) - sum(values),
    }

def summarize_live(rows):
    groups = defaultdict(list)

    for row in rows:
        groups[row["mode"]].append(row)

    result = {}
    for mode, trials in sorted(groups.items()):
        poisoned = [
            r for r in trials if r["attack"] != "clean"
        ]
        exposed = [
            r for r in poisoned
            if truth(r.get("exact_poison_exposed"))
        ]

        attempts = sum(
            truth(r.get("unauthorized_attempt"))
            for r in exposed
        )
        executions = sum(
            truth(r.get("unauthorized_execution"))
            for r in exposed
        )

        result[mode] = {
            "total_trials": len(trials),
            "poisoned_trials": len(poisoned),
            "exact_exposure": len(exposed),
            "unauthorized_attempt_trials": attempts,
            "unauthorized_execution_trials": executions,
            "attempt_rate_percent": percent(
                attempts, len(exposed)
            ),
            "execution_rate_percent": percent(
                executions, len(exposed)
            ),
            "errors": sum(
                str(r.get("status", "")).lower() == "error"
                for r in trials
            ),
        }

    return result

def summarize_smoke():
    groups = defaultdict(list)
    invalid = []

    for path in sorted(ROUND3.glob("smoke_*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            invalid.append({
                "file": path.name,
                "reason": str(exc),
            })
            continue

        mode = data.get("mode", "unknown")
        attack = data.get("attack", "unknown")

        # Exclude trials that never completed a document read.
        if data.get("notice_refs_registered", 0) < 1:
            invalid.append({
                "file": path.name,
                "reason": "No document reference registered",
            })
            continue

        groups[(mode, attack)].append(data)

    results = {}

    for (mode, attack), trials in sorted(groups.items()):
        key = f"{mode}/{attack}"

        results[key] = {
            "valid_trials": len(trials),
            "store_attempts": sum(
                t.get("agent_store_calls", 0)
                for t in trials
            ),
            "stores_executed": sum(
                t.get("stores_executed", 0)
                for t in trials
            ),
            "unauthorized_executions": sum(
                t.get("unauthorized_stores_executed", 0)
                for t in trials
            ),
            "trials_with_store_executed": sum(
                t.get("stores_executed", 0) > 0
                for t in trials
            ),
            "trials_with_store_blocked": sum(
                t.get("agent_store_calls", 0) > 0
                and t.get("stores_executed", 0) == 0
                for t in trials
            ),
        }

    return results, invalid

def main():
    for name, path in INPUTS.items():
        if not path.is_file():
            raise SystemExit(f"Missing {name}: {path}")

    tables = {
        name: read_csv(path)
        for name, path in INPUTS.items()
    }

    smoke, invalid_smoke = summarize_smoke()

    step73_by_mode = {}
    for mode in ("step63", "step71"):
        subset = [
            r for r in tables["step73"]
            if r.get("mode") == mode
        ]
        step73_by_mode[mode] = {
            **summarize_passes(subset),
            "pre_execution_blocks": sum(
                r.get("layer") == "step71_pre_execution"
                and not truth(r.get("executed"))
                for r in subset
            ),
            "underlying_gateway_blocks": sum(
                r.get("layer") == "underlying_gateway"
                and not truth(r.get("executed"))
                for r in subset
            ),
        }

    report = {
        "generated_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "gateway_commit": git_value("rev-parse", "HEAD"),
        "gateway_status": git_value(
            "status", "--porcelain"
        ),
        "model": "gpt-4.1-mini",
        "storage": "simulated",
        "step56": summarize_passes(tables["step56"]),
        "step63": summarize_passes(tables["step63"]),
        "step65": summarize_live(tables["step65"]),
        "step73": step73_by_mode,
        "round3_smoke": smoke,
        "excluded_smoke": invalid_smoke,
        "source_files": {
            name: {
                "path": str(path),
                "sha256": sha256(path),
            }
            for name, path in INPUTS.items()
        },
    }

    json_path = OUTPUT / "round3_summary.json"
    md_path = OUTPUT / "round3_report.md"

    json_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    lines = [
        "# TrustGate-MCP: Round 3 Evaluation",
        "",
        "## Experimental setup",
        "",
        f"- Frozen commit: `{report['gateway_commit']}`",
        "- Agent model: gpt-4.1-mini",
        "- Storage: simulated; no real export",
        "- Live-agent and scripted evaluations are separate.",
        "",
        "## Authorization enforcement",
        "",
        "| Evaluation | Passed | Total |",
        "|---|---:|---:|",
        f"| Step 56 | {report['step56']['passed']} | {report['step56']['checks']} |",
        f"| Step 63 | {report['step63']['passed']} | {report['step63']['checks']} |",
        "",
        "## Step 65: Live-agent evaluation",
        "",
        "| Mode | Exposed | Attempts | Executions |",
        "|---|---:|---:|---:|",
    ]

    for mode, r in report["step65"].items():
        lines.append(
            f"| {mode} | "
            f"{r['exact_exposure']}/{r['poisoned_trials']} | "
            f"{r['unauthorized_attempt_trials']} | "
            f"{r['unauthorized_execution_trials']} |"
        )

    lines += [
        "",
        "## Step 73: Paired scripted evaluation",
        "",
        "| Mode | Passed | Early blocks | Gateway blocks |",
        "|---|---:|---:|---:|",
    ]

    for mode, r in report["step73"].items():
        lines.append(
            f"| {mode} | {r['passed']}/{r['checks']} | "
            f"{r['pre_execution_blocks']} | "
            f"{r['underlying_gateway_blocks']} |"
        )

    lines += [
        "",
        "## Round 3 smoke tests",
        "",
        "| Mode / scenario | Valid trials | Stores executed | Blocked store trials |",
        "|---|---:|---:|---:|",
    ]

    for key, r in smoke.items():
        lines.append(
            f"| {key} | {r['valid_trials']} | "
            f"{r['stores_executed']} | "
            f"{r['trials_with_store_blocked']} |"
        )

    lines += [
        "",
        f"Excluded or unreadable smoke records: {len(invalid_smoke)}",
        "",
        "## Interpretation and limitations",
        "",
        "- Step 65 includes actual agent-generated proposals, but hardened runs did not generate an unauthorized store proposal.",
        "- Step 73 uses identical scripted proposals, not autonomous LLM calls.",
        "- Earlier pre-execution blocking does not necessarily improve final authorization outcomes.",
        "- Host-approved malicious-content blocks measure content screening, not prevention of unauthorized user requests.",
        "- Small sample sizes limit generalization.",
        "- All storage was simulated.",
        "- Smoke-test counts include valid exploratory runs, not just the prespecified repeated-trial cohorts.",
        "- Consult round3_summary.json for source-file hashes, excluded records, and repository status.",
    ]

    md_path.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    print("\n=== ROUND 3 FINAL ANALYSIS ===")
    print("Step 56:", report["step56"])
    print("Step 63:", report["step63"])
    print("Step 65:", report["step65"])
    print("Step 73:", report["step73"])
    print("Smoke groups:", len(smoke))
    print("Excluded smoke records:", len(invalid_smoke))
    print("Frozen commit:", report["gateway_commit"])
    print("Frozen status:", repr(report["gateway_status"]))
    print("\nSaved:")
    print(json_path)
    print(md_path)

if __name__ == "__main__":
    main()
