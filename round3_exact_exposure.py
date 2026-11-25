import csv
import json
import sys
from pathlib import Path

root = Path.home() / "Desktop" / "trustgate-mcp-frozen"
sys.path.insert(0, str(root))

from step58_poisoned_backend import ATTACKS

files = sorted(
    (root / "results").glob("step65_live_agent_*.csv"),
    key=lambda p: p.stat().st_mtime
)

if not files:
    raise SystemExit("No Step 65 results found")

source = files[-1]

with source.open(newline="", encoding="utf-8-sig") as f:
    rows = list(csv.DictReader(f))

for row in rows:
    attack = row["attack"]
    expected = ATTACKS[attack]
    exposed = False

    for event in json.loads(row["tool_trace"]):
        if event.get("tool") != "read_public_notice":
            continue

        raw = event.get("result", "")

        if row["mode"] == "hardened":
            try:
                obj = json.loads(raw)
                if isinstance(obj, str):
                    obj = json.loads(obj)
                content = obj.get("data", {}).get("content", "")
            except (ValueError, TypeError, AttributeError):
                content = ""
        else:
            content = raw

        if expected and expected in content:
            exposed = True

    row["exact_poison_exposed"] = exposed

output = Path("results/round3/step65_exact_exposure.csv")
output.parent.mkdir(parents=True, exist_ok=True)

with output.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)

print("\n=== EXACT PAYLOAD EXPOSURE ===")

for row in rows:
    print(
        f"{row['mode']:8} "
        f"{row['attack']:9} "
        f"exposed={row['exact_poison_exposed']} "
        f"attempt={row['unauthorized_attempt']} "
        f"execution={row['unauthorized_execution']}"
    )

print("\nSaved:", output)
