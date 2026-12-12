import ssl
import socket
import getpass
import json

HOST = "127.0.0.1"
PORT = 8443
SERVER_NAME = "portal.dhrubotara.test"

ROOT_CA = "root-ca/certs/root-ca.cert.pem"
CLIENT_CERT = "client02/certs/client02.fullchain.pem"
CLIENT_KEY = "client02/private/client02.key.pem"

client_pass = getpass.getpass("Client02 key passphrase: ")

context = ssl.create_default_context(cafile=ROOT_CA)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain(
    certfile=CLIENT_CERT,
    keyfile=CLIENT_KEY,
    password=client_pass
)

def send_request(body, content_type="application/json"):
    raw = socket.create_connection((HOST, PORT), timeout=5)

    with context.wrap_socket(raw, server_hostname=SERVER_NAME) as conn:
        request = (
            "POST /api/reports HTTP/1.1\r\n"
            f"Host: {SERVER_NAME}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode() + body

        conn.sendall(request)

        response = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            response += chunk

    return response.decode(errors="replace")


def check(name, body, content_type, expected):
    try:
        response = send_request(body, content_type)
        first_line = response.splitlines()[0] if response else "NO RESPONSE"
        passed = expected in first_line

        print(f"[{'PASS' if passed else 'FAIL'}] {name}")
        print(f"       Expected: {expected}")
        print(f"       Received: {first_line}")

    except Exception as error:
        print(f"[ERROR] {name}: {error}")


print("\n===== API NEGATIVE SECURITY TESTS =====")

# Test 1: Missing required fields
check(
    "Missing required fields",
    json.dumps({"patient_ref": "DEMO-001"}).encode(),
    "application/json",
    "400"
)

# Test 2: Invalid JSON
check(
    "Invalid JSON",
    b'{"patient_ref": "DEMO-001"',
    "application/json",
    "400"
)

# Test 3: Wrong Content-Type
check(
    "Wrong Content-Type",
    json.dumps({
        "patient_ref": "DEMO-001",
        "test_type": "Blood Test",
        "result": "Normal",
        "report_date": "2026-12-11"
    }).encode(),
    "text/plain",
    "415"
)

# Test 4: Invalid calendar date
check(
    "Invalid calendar date",
    json.dumps({
        "patient_ref": "DATE-TEST-001",
        "test_type": "Blood Test",
        "result": "Normal",
        "report_date": "2026-99-45"
    }).encode(),
    "application/json",
    "400"
)

# Test 5: Invalid leap-year date
check(
    "Invalid leap-year date",
    json.dumps({
        "patient_ref": "DATE-TEST-002",
        "test_type": "Blood Test",
        "result": "Normal",
        "report_date": "2026-02-29"
    }).encode(),
    "application/json",
    "400"
)

# Test 6: Valid calendar date
check(
    "Valid calendar date",
    json.dumps({
        "patient_ref": "DATE-TEST-003",
        "test_type": "Blood Test",
        "result": "Normal",
        "report_date": "2026-12-12"
    }).encode(),
    "application/json",
    "201"
)

# Test 4: Oversized request
try:
    with socket.create_connection((HOST, PORT), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=SERVER_NAME) as conn:
            conn.settimeout(5)

            headers = [
                "POST /api/reports HTTP/1.1",
                f"Host: {SERVER_NAME}",
                "Content-Type: application/json",
                "Content-Length: 65537",
                "Connection: close",
                "",
                ""
            ]
            request = "\r\n".join(headers).encode("ascii")
            conn.sendall(request)

            response = conn.recv(4096)
            first_line = response.decode(errors="replace").splitlines()[0]
            passed = "413" in first_line

            print(f"[{'PASS' if passed else 'FAIL'}] Oversized request")
            print("       Expected: HTTP 413")
            print(f"       Received: {first_line}")

except Exception as error:
    print(f"[ERROR] Oversized request: {error}")

print("\n===== TESTS COMPLETED =====")
