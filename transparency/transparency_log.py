#!/usr/bin/env python3

import argparse
import fcntl
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "logs" / "issuance.jsonl"
LOCK_FILE = BASE_DIR / "logs" / ".issuance.lock"

GENESIS_HASH = "0" * 64


def canonical_json(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )


def calculate_hash(event):
    payload = canonical_json(event).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def append_event(event_type, details):
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    if not isinstance(details, dict):
        raise ValueError("Event details must be a JSON object")

    if "event_hash" in details or "previous_hash" in details:
        raise ValueError("Reserved hash fields cannot be supplied")

    # Serialize all writers across verification, hashing and append.
    with LOCK_FILE.open("a", encoding="utf-8") as lock:
        os.chmod(LOCK_FILE, 0o600)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)

        if LOG_FILE.exists():
            result = verify_log()
            if not result["valid"]:
                raise RuntimeError(
                    "Log integrity check failed; refusing to append"
                )

        previous_hash = GENESIS_HASH

        if LOG_FILE.exists() and LOG_FILE.stat().st_size > 0:
            with LOG_FILE.open("rb") as log:
                for line in log:
                    if line.strip():
                        previous_hash = json.loads(line)["event_hash"]

        event = {
            "event_type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "details": details,
            "previous_hash": previous_hash
        }

        event["event_hash"] = calculate_hash(event)
        line = canonical_json(event) + "\n"

        fd = os.open(
            LOG_FILE,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600
        )

        with os.fdopen(fd, "a", encoding="utf-8") as log:
            log.write(line)
            log.flush()
            os.fsync(log.fileno())

        return event


def verify_log():
    if not LOG_FILE.exists():
        return {
            "valid": True,
            "events": 0,
            "message": "Log does not exist yet."
        }

    previous_hash = GENESIS_HASH
    count = 0

    with LOG_FILE.open("r", encoding="utf-8") as log:
        for line_number, line in enumerate(log, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                return {
                    "valid": False,
                    "line": line_number,
                    "message": "Invalid JSON"
                }

            stored_hash = event.get("event_hash")
            stored_previous = event.get("previous_hash")

            if stored_previous != previous_hash:
                return {
                    "valid": False,
                    "line": line_number,
                    "message": "Previous hash mismatch"
                }

            event_without_hash = {
                key: value
                for key, value in event.items()
                if key != "event_hash"
            }

            calculated_hash = calculate_hash(event_without_hash)

            if stored_hash != calculated_hash:
                return {
                    "valid": False,
                    "line": line_number,
                    "message": "Event hash mismatch"
                }

            previous_hash = stored_hash
            count += 1

    return {
        "valid": True,
        "events": count,
        "last_hash": previous_hash,
        "message": "Log integrity verified."
    }


def main():
    parser = argparse.ArgumentParser(
        description="Dhrubotara Certificate Transparency Log"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    add_parser = subparsers.add_parser("add")
    add_parser.add_argument("--type", required=True)
    add_parser.add_argument("--details", required=True)

    subparsers.add_parser("verify")

    args = parser.parse_args()

    if args.command == "add":
        details = json.loads(args.details)
        event = append_event(args.type, details)
        print(json.dumps(event, indent=2, ensure_ascii=False))

    elif args.command == "verify":
        result = verify_log()
        print(json.dumps(result, indent=2))

        if not result["valid"]:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
