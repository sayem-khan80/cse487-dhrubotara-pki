#!/usr/bin/env python3

import argparse
import json
import subprocess
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
LAB_DIR = PROJECT_DIR / "lab" / "ex4-test-ca"

CONFIG = LAB_DIR / "openssl.cnf"
CSR = LAB_DIR / "csr" / "test-client.csr.pem"

CERT_DIR = LAB_DIR / "certs"

sys.path.insert(0, str(Path(__file__).resolve().parent))

from transparency_log import append_event


def run_command(command):
    print("\nExecuting:", " ".join(map(str, command)))

    result = subprocess.run(
        command,
        cwd=PROJECT_DIR
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Command failed with exit code {result.returncode}"
        )


def issue_certificate(mode):

    if not CONFIG.exists():
        raise FileNotFoundError("Test CA configuration not found.")

    if not CSR.exists():
        raise FileNotFoundError("Test client CSR not found.")

    if mode == "compliant":
        extension_profile = "client_cert"
        output_file = CERT_DIR / "wrapper-client.cert.pem"

    else:
        extension_profile = "bad_client_cert"
        output_file = CERT_DIR / "wrapper-bad-client.cert.pem"

    if output_file.exists():
        raise FileExistsError(
            f"Certificate already exists: {output_file}"
        )

    command = [
        "openssl", "ca",
        "-config", str(CONFIG.relative_to(PROJECT_DIR)),
        "-extensions", extension_profile,
        "-days", "30",
        "-notext",
        "-md", "sha256",
        "-batch",
        "-in", str(CSR.relative_to(PROJECT_DIR)),
        "-out", str(output_file.relative_to(PROJECT_DIR))
    ]

    run_command(command)

    # Record successful CA issuance before policy validation.
    from cryptography import x509

    cert = x509.load_pem_x509_certificate(output_file.read_bytes())

    issuance_event = append_event(
        "CERTIFICATE_ISSUED",
        {
            "certificate": str(output_file.relative_to(PROJECT_DIR)),
            "serial": format(cert.serial_number, "X"),
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "issuance_profile": extension_profile,
            "test_mode": mode
        }
    )

    print("\nISSUANCE EVENT:")
    print(json.dumps(issuance_event, indent=2))

    validation_command = [
        sys.executable,
        str(PROJECT_DIR / "transparency" / "certificate_validator.py"),
        "--cert", str(output_file.relative_to(PROJECT_DIR)),
        "--profile", "client_cert"
    ]

    run_command(validation_command)


def main():

    parser = argparse.ArgumentParser(
        description="Dhrubotara EX4 Certificate Issuance Monitor"
    )

    parser.add_argument(
        "--mode",
        required=True,
        choices=["compliant", "negative"],
        help="Select controlled issuance test mode"
    )

    args = parser.parse_args()

    try:
        issue_certificate(args.mode)

    except Exception as error:
        print(f"\nERROR: {error}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
