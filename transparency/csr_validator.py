#!/usr/bin/env python3

import argparse
import fcntl
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import (
    rsa, ec, ed25519, ed448
)
from cryptography.x509.oid import ExtendedKeyUsageOID

try:
    from .certificate_validator import (
        create_alert, ALERT_DIR, ALERT_FILE, LOCK_FILE
    )
    from .transparency_log import append_event
except ImportError:
    from certificate_validator import (
        create_alert, ALERT_DIR, ALERT_FILE, LOCK_FILE
    )
    from transparency_log import append_event


PROJECT_DIR = Path(__file__).resolve().parent.parent


class CSRParseError(Exception):
    """Raised when a CSR cannot be decoded or parsed."""


def record_parse_failure(csr_path, error):
    """Record malformed CSR input in the alert file and transparency log."""

    csr_path = Path(csr_path)
    raw_data = csr_path.read_bytes()
    file_hash = hashlib.sha256(raw_data).hexdigest()

    details = {
        "event_type": "CSR_PARSE_FAILURE",
        "csr": str(csr_path),
        "sha256_fingerprint": file_hash,
        "profile": "unknown",
        "policy_status": "PARSE_FAILURE",
        "violations": ["CSR parsing failed"],
        "error": str(error),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    ALERT_DIR.mkdir(parents=True, exist_ok=True)

    with LOCK_FILE.open("a", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)

        event = append_event("CSR_PARSE_FAILURE", details)

        alert_record = {
            **details,
            "alert_identity": file_hash,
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

    return alert_record

PROFILES = {
    "client_cert": {
        "key_usage": {"digital_signature"},
        "eku": {ExtendedKeyUsageOID.CLIENT_AUTH},
        "sans": set()
    }
}


def get_extension(csr, extension_type):
    try:
        return csr.extensions.get_extension_for_class(
            extension_type
        ).value
    except x509.ExtensionNotFound:
        return None


def validate_public_key(public_key):
    """Validate public key algorithm and minimum strength."""

    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < 2048:
            return f"RSA key too weak: {public_key.key_size} bits (minimum 2048)"
        return None

    if isinstance(public_key, ec.EllipticCurvePublicKey):
        allowed_curves = {"secp256r1", "secp384r1", "secp521r1"}

        if public_key.curve.name not in allowed_curves:
            return f"Unsupported EC curve: {public_key.curve.name}"
        return None

    if isinstance(public_key, (ed25519.Ed25519PublicKey,
                               ed448.Ed448PublicKey)):
        return None

    return f"Unsupported public key algorithm: {type(public_key).__name__}"


def validate_critical_extensions(csr):
    """Reject unknown critical CSR extensions."""

    violations = []

    for extension in csr.extensions:
        if (
            extension.critical
            and isinstance(extension.value, x509.UnrecognizedExtension)
        ):
            violations.append(
                f"Unknown critical CSR extension: {extension.oid.dotted_string}"
            )

    return violations


def validate_csr(csr_path, ca_cert_path, profile):

    csr_path = Path(csr_path)
    ca_cert_path = Path(ca_cert_path)

    if profile not in PROFILES:
        raise ValueError(f"Unsupported profile: {profile}")

    if not csr_path.is_file():
        raise FileNotFoundError(csr_path)

    if not ca_cert_path.is_file():
        raise FileNotFoundError(ca_cert_path)

    try:
        csr = x509.load_pem_x509_csr(csr_path.read_bytes())
    except ValueError as exc:
        raise CSRParseError(str(exc)) from exc

    ca_cert = x509.load_pem_x509_certificate(
        ca_cert_path.read_bytes()
    )

    violations = []
    policy = PROFILES[profile]

    # 1. CSR signature verification
    if not csr.is_signature_valid:
        violations.append("Invalid CSR signature")

    # 2. Public key strength and algorithm policy
    public_key_violation = validate_public_key(csr.public_key())

    if public_key_violation:
        violations.append(public_key_violation)

    # 3. Reject unknown critical requested extensions
    violations.extend(validate_critical_extensions(csr))

    # 4. Strict subject policy
    csr_subject = csr.subject
    ca_subject = ca_cert.subject

    # Reject duplicate identity attributes to prevent ambiguous subjects.
    unique_subject_fields = [
        x509.NameOID.COUNTRY_NAME,
        x509.NameOID.STATE_OR_PROVINCE_NAME,
        x509.NameOID.ORGANIZATION_NAME,
        x509.NameOID.COMMON_NAME,
    ]

    for oid in unique_subject_fields:
        values = csr_subject.get_attributes_for_oid(oid)

        if len(values) > 1:
            violations.append(
                f"Duplicate subject field: {oid._name} ({len(values)} values)"
            )

    matching_fields = [
        x509.NameOID.COUNTRY_NAME,
        x509.NameOID.STATE_OR_PROVINCE_NAME,
        x509.NameOID.ORGANIZATION_NAME
    ]

    for oid in matching_fields:
        csr_values = csr_subject.get_attributes_for_oid(oid)
        ca_values = ca_subject.get_attributes_for_oid(oid)

        if not csr_values:
            violations.append(f"Missing subject field: {oid._name}")
        elif not ca_values or csr_values[0].value != ca_values[0].value:
            violations.append(f"Subject mismatch: {oid._name}")

    if not csr_subject.get_attributes_for_oid(
        x509.NameOID.COMMON_NAME
    ):
        violations.append("Missing Common Name")

    # 5. Requested extension policy
    basic = get_extension(csr, x509.BasicConstraints)

    if basic is not None and basic.ca:
        violations.append("CSR requests CA:TRUE")

    key_usage = get_extension(csr, x509.KeyUsage)

    if key_usage is not None:
        actual = set()

        for name in (
            "digital_signature",
            "content_commitment",
            "key_encipherment",
            "data_encipherment",
            "key_agreement",
            "key_cert_sign",
            "crl_sign"
        ):
            if getattr(key_usage, name):
                actual.add(name)

        if actual != policy["key_usage"]:
            violations.append(
                f"Requested Key Usage mismatch: {sorted(actual)}"
            )

    eku = get_extension(csr, x509.ExtendedKeyUsage)

    if eku is not None and set(eku) != policy["eku"]:
        violations.append("Requested Extended Key Usage mismatch")

    san = get_extension(csr, x509.SubjectAlternativeName)

    if san is not None:
        actual_sans = {
            (type(name).__name__, str(name.value))
            for name in san
        }

        if actual_sans != policy["sans"]:
            violations.append("Unexpected Subject Alternative Name")

    result = {
        "event_type": "CSR_POLICY_VALIDATION",
        "certificate": None,
        "csr": str(csr_path),
        "serial": None,
        "subject": csr.subject.rfc4514_string(),
        "issuer": ca_cert.subject.rfc4514_string(),
        "profile": profile,
        "sha256_fingerprint": hashlib.sha256(
            csr.public_bytes(__import__(
                "cryptography.hazmat.primitives.serialization",
                fromlist=["Encoding"]
            ).Encoding.DER)
        ).hexdigest(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "policy_status": "VIOLATION" if violations else "COMPLIANT",
        "violations": violations
    }

    if violations:
        create_alert(result)

    return result


def main():

    parser = argparse.ArgumentParser(
        description="Dhrubotara CSR Pre-issuance Policy Validator"
    )

    parser.add_argument("--csr", required=True)
    parser.add_argument("--ca-cert", required=True)
    parser.add_argument(
        "--profile",
        choices=PROFILES.keys(),
        required=True
    )

    args = parser.parse_args()

    try:
        result = validate_csr(
            args.csr,
            args.ca_cert,
            args.profile
        )
    except CSRParseError as exc:
        try:
            alert = record_parse_failure(args.csr, exc)
            print(json.dumps(alert, indent=2))
            print("\nALERT: CSR parsing failed; event recorded.")
        except Exception as log_exc:
            print(
                f"ERROR: CSR parsing failed and alert logging failed: {log_exc}",
                file=sys.stderr
            )
        raise SystemExit(1)

    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)

    print(json.dumps(result, indent=2))

    if result["policy_status"] == "VIOLATION":
        print("\nALERT: CSR violates issuance policy.")
        raise SystemExit(2)

    print("\nPASS: CSR complies with pre-issuance policy.")


if __name__ == "__main__":
    main()
