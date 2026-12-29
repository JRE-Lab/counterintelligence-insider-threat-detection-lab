#!/usr/bin/env python3
"""Generate synthetic user-activity logs with injected insider-threat behavior."""

import csv
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
CONFIG_PATH = ROOT / "lab" / "config.json"
START = datetime(2024, 9, 16, tzinfo=timezone.utc)


def load_csv(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def make_event(when: datetime, user_id: str, event_type: str, **fields) -> dict:
    event = {
        "timestamp": when.isoformat(),
        "user_id": user_id,
        "event_type": event_type,
        "status": "success",
        "asset_id": "",
        "asset_path": "",
        "bytes_out": 0,
    }
    event.update(fields)
    return event


def normal_day(rng: random.Random, day: datetime, user_id: str, count: int) -> list[dict]:
    """Business-hours logins and access to ordinary, non-sensitive files."""
    events = [make_event(day + timedelta(hours=8, minutes=rng.randint(0, 59)), user_id, "login")]
    for _ in range(count - 1):
        when = day + timedelta(hours=9, minutes=rng.randint(0, 8 * 60 - 1))
        events.append(
            make_event(
                when,
                user_id,
                "file_access",
                asset_path=f"/srv/shared/doc_{rng.randint(1, 200):03d}.docx",
                bytes_out=rng.randint(1_000, 500_000),
            )
        )
    return events


def anomalous_burst(rng: random.Random, day: datetime, user_id: str, assets: list[dict]) -> list[dict]:
    """Failed logins, an off-hours login, a USB insert and a bulk copy."""
    start = day + timedelta(hours=22, minutes=rng.randint(0, 20))
    events = [
        make_event(start + timedelta(minutes=i), user_id, "login", status="failed") for i in range(5)
    ]
    events.append(make_event(start + timedelta(minutes=6), user_id, "login"))
    events.append(make_event(start + timedelta(minutes=10), user_id, "usb_insert"))
    asset = rng.choice(assets)
    events.append(
        make_event(
            start + timedelta(minutes=15),
            user_id,
            "file_access",
            asset_id=asset["asset_id"],
            asset_path=asset["path"],
            bytes_out=rng.randint(60_000_000, 200_000_000),
        )
    )
    return events


def simulate(config: dict, users: list[dict], assets: list[dict]) -> list[dict]:
    rng = random.Random(config["seed"])
    low, high = config["events_per_user_per_day"]
    events: list[dict] = []
    for user in users:
        for offset in range(config["days"]):
            events += normal_day(rng, START + timedelta(days=offset), user["user_id"], rng.randint(low, high))
        if user["user_id"] in config["anomaly_users"]:
            day = START + timedelta(days=rng.randrange(config["days"]))
            events += anomalous_burst(rng, day, user["user_id"], assets)
    return sorted(events, key=lambda event: event["timestamp"])


def main() -> None:
    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))["simulation"]
    events = simulate(config, load_csv(DATA_DIR / "hr_records.csv"), load_csv(DATA_DIR / "sensitive_assets.csv"))
    output = DATA_DIR / "uam_logs.jsonl"
    with output.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event) + "\n")
    print(f"Wrote {len(events)} synthetic events to {output}")


if __name__ == "__main__":
    main()
