#!/usr/bin/env python3

import argparse
import fcntl
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID

try:
    from .transparency_log import append_event
except ImportError:
    from transparency_log import append_event


BASE_DIR = Path(__file__).resolve().parent
ALERT_DIR = BASE_DIR / "alerts"
ALERT_FILE = ALERT_DIR / "policy_alerts.jsonl"
LOCK_FILE = ALERT_DIR / ".policy_alerts.lock"


POLICIES = {
    "server_cert": {
        "required_eku": {ExtendedKeyUsageOID.SERVER_AUTH},
        "required_key_usage": {
            "digital_signature",
            "key_encipherment"
        },
        "required_sans": {
            ("DNSName", "portal.dhrubotara.test"),
            ("DNSName", "api.dhrubotara.test")
        }
    },
    "client_cert": {
        "required_eku": {ExtendedKeyUsageOID.CLIENT_AUTH},
        "required_key_usage": {"digital_signature"},
        "required_sans": set()
    },
    "pdf_signer_cert": {
        "required_eku": set(),
        "required_key_usage": {
            "digital_signature",
            "content_commitment"
        },
        "required_sans": set()
    }
}


def get_extension(cert, extension_type):
    try:
        return cert.extensions.get_extension_for_class(
            extension_type
        ).value
    except x509.ExtensionNotFound:
        return None


def get_actual_key_usage(key_usage):
    names = [
        "digital_signature",
        "content_commitment",
        "key_encipherment",
        "data_encipherment",
        "key_agreement",
        "key_cert_sign",
        "crl_sign"
    ]

    actual = set()

    for name in names:
        if getattr(key_usage, name):
            actual.add(name)

    return actual


def get_actual_sans(san):
    """
    Include every GeneralName type, not only DNS names.
    This prevents unapproved SAN types from being ignored.
    """
    if san is None:
        return set()

    actual = set()

    for name in san:
        actual.add((
            type(name).__name__,
            str(name.value)
        ))

    return actual


def validate_certificate(cert_path, profile):
    cert_path = Path(cert_path)

    if profile not in POLICIES:
        raise ValueError(f"Unknown certificate profile: {profile}")

    if not cert_path.is_file():
        raise FileNotFoundError(
            f"Certificate file not found: {cert_path}"
        )

    cert = x509.load_pem_x509_certificate(
        cert_path.read_bytes()
    )

    policy = POLICIES[profile]
    violations = []

    fingerprint = cert.fingerprint(
        hashes.SHA256()
    ).hex()

    # Certificate validity period
    now = datetime.now(timezone.utc)

    if now < cert.not_valid_before_utc:
        violations.append("Certificate is not yet valid")

    if now > cert.not_valid_after_utc:
        violations.append("Certificate has expired")

    # Basic Constraints
    basic = get_extension(cert, x509.BasicConstraints)

    if basic is None:
        violations.append("Missing Basic Constraints")
    elif basic.ca:
        violations.append("Leaf certificate must have CA:FALSE")

    # Key Usage: exact match
    key_usage = get_extension(cert, x509.KeyUsage)

    if key_usage is None:
        violations.append("Missing Key Usage")
    else:
        actual_usage = get_actual_key_usage(key_usage)
        expected_usage = policy["required_key_usage"]

        missing = expected_usage - actual_usage
        unexpected = actual_usage - expected_usage

        if missing:
            violations.append(
                f"Missing Key Usage: {sorted(missing)}"
            )

        if unexpected:
            violations.append(
                f"Unexpected Key Usage: {sorted(unexpected)}"
            )

    # Extended Key Usage: exact match
    eku = get_extension(cert, x509.ExtendedKeyUsage)

    actual_eku = set(eku) if eku is not None else set()
    expected_eku = policy["required_eku"]

    if actual_eku != expected_eku:
        violations.append(
            "Extended Key Usage mismatch: "
            f"expected={sorted(oid.dotted_string for oid in expected_eku)}, "
            f"actual={sorted(oid.dotted_string for oid in actual_eku)}"
        )

    # Subject Alternative Name: exact match, all GeneralName types
    san = get_extension(
        cert,
        x509.SubjectAlternativeName
    )

    actual_sans = get_actual_sans(san)
    expected_sans = policy["required_sans"]

    if actual_sans != expected_sans:
        violations.append(
            "Subject Alternative Name mismatch: "
            f"expected={sorted(expected_sans)}, "
            f"actual={sorted(actual_sans)}"
        )

    result = {
        "timestamp": now.isoformat(),
        "certificate": str(cert_path),
        "serial": format(cert.serial_number, "X"),
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "profile": profile,
        "sha256_fingerprint": fingerprint,
        "policy_status": (
            "COMPLIANT" if not violations else "VIOLATION"
        ),
        "violations": violations
    }

    if violations:
        create_alert(result)

    return result


def create_alert(result):
    """
    Prevent duplicate alerts for the same certificate,
    profile and violation set.

    A file lock protects the check-and-append operation
    against concurrent validator processes.
    """
    ALERT_DIR.mkdir(parents=True, exist_ok=True)

    alert_identity = hashlib.sha256(
        json.dumps(
            {
                "fingerprint": result["sha256_fingerprint"],
                "profile": result["profile"],
                "violations": sorted(result["violations"])
            },
            sort_keys=True,
            separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()

    with LOCK_FILE.open("a", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)

        # Check whether this exact alert already exists
        if ALERT_FILE.exists():
            with ALERT_FILE.open("r", encoding="utf-8") as existing:
                for line in existing:
                    try:
                        old_alert = json.loads(line)
                    except json.JSONDecodeError:
                        continue

                    old_identity = hashlib.sha256(
                        json.dumps(
                            {
                                "fingerprint": old_alert.get(
                                    "sha256_fingerprint"
                                ),
                                "profile": old_alert.get("profile"),
                                "violations": sorted(
                                    old_alert.get("violations", [])
                                )
                            },
                            sort_keys=True,
                            separators=(",", ":")
                        ).encode("utf-8")
                    ).hexdigest()

                    if old_identity == alert_identity:
                        return

        # Append transparency event only for a new alert
        event = append_event(
            "POLICY_VIOLATION",
            result
        )

        alert_record = {
            **result,
            "alert_identity": alert_identity,
            "transparency_event_hash": event["event_hash"]
        }

        data = (
            json.dumps(alert_record, sort_keys=True) + "\n"
        ).encode("utf-8")

        fd = os.open(
            ALERT_FILE,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600
        )

        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Dhrubotara X.509 Certificate Policy Validator"
        )
    )

    parser.add_argument("--cert", required=True)
    parser.add_argument(
        "--profile",
        required=True,
        choices=POLICIES.keys()
    )

    args = parser.parse_args()

    try:
        result = validate_certificate(
            args.cert,
            args.profile
        )
    except Exception as exc:
        print(f"ERROR: {exc}")
        raise SystemExit(1)

    print(json.dumps(result, indent=2))

    if result["policy_status"] == "VIOLATION":
        print("\nALERT: Certificate violates profile policy.")
        raise SystemExit(2)

    print("\nPASS: Certificate complies with profile policy.")


if __name__ == "__main__":
    main()
