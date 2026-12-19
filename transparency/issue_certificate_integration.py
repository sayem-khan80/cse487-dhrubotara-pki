#!/usr/bin/env python3

import argparse
import json
import subprocess
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
LAB_DIR = PROJECT_DIR / "lab" / "ex4-mainca-integration-test"

CONFIG = LAB_DIR / "openssl.cnf"
CA_CERT = LAB_DIR / "certs" / "test-ca.cert.pem"
CERT_DIR = LAB_DIR / "certs"

sys.path.insert(0, str(Path(__file__).resolve().parent))

from transparency_log import append_event


def run_command(command):
    print("\nExecuting:", " ".join(map(str, command)))

    return subprocess.run(
        command,
        cwd=PROJECT_DIR
    ).returncode


def issue_certificate(csr_path, output_name):

    csr_path = Path(csr_path).resolve()

    if not CONFIG.is_file():
        raise FileNotFoundError(CONFIG)

    if not CA_CERT.is_file():
        raise FileNotFoundError(CA_CERT)

    if not csr_path.is_file():
        raise FileNotFoundError(csr_path)

    if Path(output_name).name != output_name:
        raise ValueError("Output must be a filename, not a path.")

    output_file = CERT_DIR / output_name

    if output_file.exists():
        raise FileExistsError(output_file)

    # Stage 1: Pre-issuance CSR validation
    preflight = [
        sys.executable,
        str(PROJECT_DIR / "transparency" / "csr_validator.py"),
        "--csr", str(csr_path),
        "--ca-cert", str(CA_CERT),
        "--profile", "client_cert"
    ]

    print("\n===== STAGE 1: CSR PREFLIGHT =====")

    result = run_command(preflight)

    if result != 0:
        print("\nREJECTED: CSR failed pre-issuance policy.")
        raise SystemExit(result)

    # Stage 2: CA issuance
    issuance = [
        "openssl", "ca",
        "-config", str(CONFIG.relative_to(PROJECT_DIR)),
        "-name", "CA_default",
        "-extensions", "client_cert",
        "-in", str(csr_path.relative_to(PROJECT_DIR)),
        "-out", str(output_file.relative_to(PROJECT_DIR)),
        "-batch",
        "-notext"
    ]

    print("\n===== STAGE 2: CERTIFICATE ISSUANCE =====")

    result = run_command(issuance)

    if result != 0:
        raise RuntimeError(
            f"OpenSSL issuance failed with exit code {result}"
        )

    # Stage 3: Post-issuance certificate validation
    validation = [
        sys.executable,
        str(PROJECT_DIR / "transparency" / "certificate_validator.py"),
        "--cert", str(output_file.relative_to(PROJECT_DIR)),
        "--profile", "client_cert"
    ]

    print("\n===== STAGE 3: CERTIFICATE VALIDATION =====")

    result = run_command(validation)

    if result != 0:
        raise RuntimeError(
            "Issued certificate failed post-issuance validation. "
            "Manual investigation and revocation are required."
        )

    # Stage 4: Successful issuance transparency event
    from cryptography import x509

    cert = x509.load_pem_x509_certificate(
        output_file.read_bytes()
    )

    event = append_event(
        "CERTIFICATE_ISSUED",
        {
            "certificate": str(output_file.relative_to(PROJECT_DIR)),
            "serial": format(cert.serial_number, "X"),
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "issuance_profile": "client_cert",
            "pre_issuance_validation": "COMPLIANT",
            "post_issuance_validation": "COMPLIANT"
        }
    )

    print("\n===== ISSUANCE EVENT =====")
    print(json.dumps(event, indent=2))

    print("\nSUCCESS: Certificate issued and validated.")


def main():

    parser = argparse.ArgumentParser(
        description="Dhrubotara EX4 Pre-issuance Integration Wrapper"
    )

    parser.add_argument("--csr", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    try:
        issue_certificate(args.csr, args.output)
    except SystemExit:
        raise
    except Exception as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
