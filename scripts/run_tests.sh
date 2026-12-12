#!/usr/bin/env bash
set -u
cd "$(dirname "$0")/.."

python - <<'PY'
import ssl
import socket
import subprocess
import getpass
import sys
import shutil

ROOT = "root-ca/certs/root-ca.cert.pem"
ISSUING = "issuing-ca/certs/issuing-ca.cert.pem"
CRL = "issuing-ca/crl/issuing-ca.crl.pem"

HOST = "127.0.0.1"
PORT = 8443

passed = 0
failed = 0

def report(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"[PASS] {name}")
    else:
        failed += 1
        print(f"[FAIL] {name}")
        if detail:
            print("       ", detail)

def command(cmd):
    return subprocess.run(
        cmd, capture_output=True, text=True
    )

print("\n===== DHRUBOTARA SECURITY TEST SUITE =====\n")

# TEST 1: Root CA -> Issuing CA
r = command([
    "openssl", "verify",
    "-CAfile", ROOT,
    ISSUING
])
report("Root CA -> Issuing CA chain",
       r.returncode == 0, r.stdout + r.stderr)

# Get Client02 key passphrase without storing it
client_pass = getpass.getpass(
    "Client02 private-key passphrase: "
)

# Helper: perform a complete HTTPS request and read the response
def https_request(ctx, hostname="portal.dhrubotara.test"):
    with socket.create_connection((HOST, PORT), timeout=5) as raw:
        with ctx.wrap_socket(
            raw, server_hostname=hostname
        ) as conn:
            conn.settimeout(5)
            conn.sendall(
                b"GET / HTTP/1.1\r\n"
                b"Host: portal.dhrubotara.test\r\n"
                b"Connection: close\r\n\r\n"
            )
            chunks = []
            while True:
                try:
                    data = conn.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
                except (ssl.SSLError, ConnectionError, OSError):
                    break
            return b"".join(chunks).decode(errors="replace")


# TEST 2: Valid Client02 mTLS
try:
    ctx = ssl.create_default_context(cafile=ROOT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(
        "client02/certs/client02.fullchain.pem",
        "client02/private/client02.key.pem",
        password=client_pass
    )

    response = https_request(ctx)
    report(
        "Valid Client02 mTLS",
        "HTTP/1.0 200" in response and "Dhrubotara Diagnostics Ltd." in response,
        response[:500] if response else "No HTTP response received"
    )
except Exception as e:
    report("Valid Client02 mTLS", False, str(e))


# TEST 3: Hostname mismatch rejection
try:
    ctx = ssl.create_default_context(cafile=ROOT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(
        "client02/certs/client02.fullchain.pem",
        "client02/private/client02.key.pem",
        password=client_pass
    )

    https_request(ctx, hostname="wrong.dhrubotara.test")
    report("Hostname mismatch rejection", False,
           "Client accepted an invalid server hostname")

except ssl.SSLCertVerificationError as e:
    report("Hostname mismatch rejection", True, e.verify_message)

except Exception as e:
    report("Hostname mismatch rejection", False, str(e))


# TEST 4: Connection without a client certificate
try:
    ctx = ssl.create_default_context(cafile=ROOT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    response = https_request(ctx)
    rejected = "HTTP/1.0 200" not in response

    report(
        "No client certificate rejection",
        rejected,
        "Server rejected the connection" if rejected
        else "Server accepted a connection without a client certificate"
    )
except (ssl.SSLError, ConnectionError, OSError) as e:
    report("No client certificate rejection", True, str(e))
except Exception as e:
    report("No client certificate rejection", False, str(e))


# TEST 5: Untrusted rogue client certificate
try:
    ctx = ssl.create_default_context(cafile=ROOT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(
        "tests/untrusted-client/rogue-client.cert.pem",
        "tests/untrusted-client/rogue-client.key.pem",
        password=lambda: getpass.getpass(
            "Rogue key passphrase (only if requested): "
        )
    )

    response = https_request(ctx)
    rejected = "HTTP/1.0 200" not in response

    report(
        "Untrusted rogue client rejection",
        rejected,
        "Server rejected the rogue certificate" if rejected
        else "Server accepted the rogue certificate"
    )
except (ssl.SSLError, ConnectionError, OSError) as e:
    report("Untrusted rogue client rejection", True, str(e))
except Exception as e:
    report("Untrusted rogue client rejection", False, str(e))


# TEST 6: Revoked Client01 certificate
r = command([
    "openssl", "verify", "-crl_check",
    "-CAfile", ROOT,
    "-untrusted", ISSUING,
    "-CRLfile", CRL,
    "client/certs/client.cert.pem"
])
revoked = (
    r.returncode != 0
    and "certificate revoked" in (r.stdout + r.stderr).lower()
)
report("Revoked Client01 certificate rejection",
       revoked, r.stdout + r.stderr)

# TEST 7: Original signed PDF
pyhanko = shutil.which("pyhanko") or ".venv/bin/pyhanko"
r = command([
    pyhanko, "sign", "validate",
    "--trust", ROOT,
    "--other-certs", ISSUING,
    "report-signer/signed/signed-diagnostic-report.pdf"
])
original_valid = (
    r.returncode == 0
    and "INTACT:TRUSTED,UNTOUCHED" in
        (r.stdout + r.stderr)
)
report("Original PDF signature validation",
       original_valid, r.stdout + r.stderr)

# TEST 8: Byte-tampered PDF
r = command([
    pyhanko, "sign", "validate",
    "--trust", ROOT,
    "--other-certs", ISSUING,
    "tests/pdf-tampering/byte-tampered-report.pdf"
])
tamper_detected = (
    "INVALID" in (r.stdout + r.stderr).upper()
    or "DIGEST MISMATCH" in (r.stdout + r.stderr).upper()
)
report("Tampered PDF detection",
       tamper_detected, r.stdout + r.stderr)

print("\n===== FINAL TEST SUMMARY =====")
print(f"PASS: {passed}")
print(f"FAIL: {failed}")
print(f"TOTAL: {passed + failed}")

sys.exit(1 if failed else 0)
PY
