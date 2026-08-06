"""Generate synthetic security telemetry for the demo pipeline."""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path


USERS = [
    ("alice", "analyst"),
    ("ben", "engineer"),
    ("chloe", "admin"),
    ("dev-service", "service"),
]


def generate(output_dir: Path, count: int = 120, seed: int = 42) -> None:
    """Write deterministic JSONL database events and unstructured auth logs."""
    random.seed(seed)
    output_dir.mkdir(parents=True, exist_ok=True)
    base = datetime(2026, 8, 1, 8, 0, tzinfo=timezone.utc)

    db_path = output_dir / "database_events.jsonl"
    auth_path = output_dir / "auth.log"

    with db_path.open("w", encoding="utf-8") as db_file:
        for i in range(count):
            user, role = random.choice(USERS)
            event = {
                "timestamp": (base + timedelta(minutes=i * 3)).isoformat(),
                "source": "database",
                "user": user,
                "role": role,
                "action": random.choice(["SELECT", "SELECT", "UPDATE", "LOGIN"]),
                "resource": random.choice(["customer_profiles", "transactions", "public_rates"]),
                "success": True,
                "mfa": True,
                "rows": random.randint(1, 250),
            }
            db_file.write(json.dumps(event) + "\n")

        # Known violations make the demo deterministic and explainable.
        violations = [
            {"timestamp": "2026-08-02T02:14:00+00:00", "source": "database", "user": "chloe", "role": "admin", "action": "LOGIN", "resource": "prod-db", "success": True, "mfa": True, "rows": 0},
            {"timestamp": "2026-08-02T11:30:00+00:00", "source": "database", "user": "alice", "role": "analyst", "action": "SELECT", "resource": "customer_profiles", "success": True, "mfa": True, "rows": 20},
            {"timestamp": "2026-08-02T12:45:00+00:00", "source": "database", "user": "chloe", "role": "admin", "action": "UPDATE", "resource": "transactions", "success": True, "mfa": False, "rows": 2},
            {"timestamp": "2026-08-02T13:15:00+00:00", "source": "database", "user": "ben", "role": "engineer", "action": "EXPORT", "resource": "transactions", "success": True, "mfa": True, "rows": 5000},
        ]
        for event in violations:
            db_file.write(json.dumps(event) + "\n")

    with auth_path.open("w", encoding="utf-8") as auth_file:
        for i in range(6):
            ts = base + timedelta(hours=1, minutes=i)
            auth_file.write(f"{ts.isoformat()} AUTH user=unknown success=false ip=203.0.113.77\n")
        auth_file.write(f"{(base + timedelta(hours=2)).isoformat()} AUTH user=alice success=true ip=10.0.0.5\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("data"))
    parser.add_argument("--count", type=int, default=120)
    args = parser.parse_args()
    generate(args.output, args.count)
    print(f"Synthetic telemetry written to {args.output}")


if __name__ == "__main__":
    main()

