import ssl
import json
import getpass
import uuid
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit
from http.server import HTTPServer, BaseHTTPRequestHandler

ROOT_CA = "root-ca/certs/root-ca.cert.pem"
ISSUING_CRL = "issuing-ca/crl/issuing-ca.crl.pem"

SERVER_CERT = "server/certs/server.fullchain.pem"
SERVER_KEY = "server/private/server.key.pem"

REPORT_DIR = Path("portal/submissions")
MAX_BODY_SIZE = 65536


def get_client_identity(cert):
    if not cert:
        return "Unknown"

    for group in cert.get("subject", ()):
        for key, value in group:
            if key == "commonName":
                return value

    return "Unknown"


class SecureHandler(BaseHTTPRequestHandler):

    def end_headers(self):
        self.send_header(
            "Strict-Transport-Security",
            "max-age=31536000"
        )
        super().end_headers()

    def send_json(self, status, data):
        body = json.dumps(data, indent=4).encode()

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; "
                         "style-src 'self' 'unsafe-inline'; "
                         "script-src 'self' 'unsafe-inline'; "
                         "frame-ancestors 'none'; "
                         "base-uri 'none'; form-action 'self'")
        self.send_header("Permissions-Policy",
                         "camera=(), microphone=(), geolocation=()")
        self.end_headers()

        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            print("[HTTPS] Client disconnected before response completed.")

    def get_authenticated_client(self):
        cert = self.connection.getpeercert()

        if not cert:
            return None

        return get_client_identity(cert)

    def do_GET(self):
        path = urlsplit(self.path).path
        client = self.get_authenticated_client()

        if not client:
            self.send_json(401, {"error": "Client certificate required"})
            return

        if path == "/":
            try:
                html = Path("portal/index.html").read_text(encoding="utf-8")
                body = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Security-Policy",
                                 "default-src 'self'; "
                                 "style-src 'self' 'unsafe-inline'; "
                                 "script-src 'self' 'unsafe-inline'; "
                                 "frame-ancestors 'none'; "
                                 "base-uri 'none'; form-action 'self'")
                self.send_header("Permissions-Policy",
                                 "camera=(), microphone=(), geolocation=()")
                self.end_headers()

                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    print("[HTTPS] Client disconnected before portal loaded.")
            except OSError:
                self.send_json(500, {"error": "Portal unavailable"})
            return

        if path in ("/style.css", "/app.js"):
            asset = Path("portal") / path.lstrip("/")

            content_type = (
                "text/css; charset=utf-8"
                if path == "/style.css"
                else "application/javascript; charset=utf-8"
            )

            try:
                body = asset.read_bytes()
            except FileNotFoundError:
                self.send_json(404, {"error": "Static file not found"})
                return

            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                print("[HTTPS] Client disconnected while loading static file")

            return

        if path == "/api/reports":
            try:
                authorised_clients = {
                    "Dhrubotara Branch Client 02"
                }

                if client not in authorised_clients:
                    self.send_json(403, {
                        "error": "Forbidden",
                        "message": "Client is not authorised to access reports"
                    })
                    return

                reports = []
                REPORT_DIR.mkdir(parents=True, exist_ok=True)

                for report_file in sorted(REPORT_DIR.glob("*.json")):
                    report = json.loads(
                        report_file.read_text(encoding="utf-8")
                    )

                    if report.get("submitted_by") == client:
                        reports.append(report)

                self.send_json(200, {
                    "total": len(reports),
                    "reports": reports
                })

            except (OSError, json.JSONDecodeError):
                self.send_json(500, {
                    "error": "Could not read reports"
                })

            return

        if path == "/api/health":
            self.send_json(200, {
                "status": "HEALTHY",
                "service": "Dhrubotara Secure API",
                "tls": "ENABLED",
                "client_authentication": "REQUIRED",
                "client": client
            })

        elif path == "/api/client":
            self.send_json(200, {
                "status": "AUTHENTICATED",
                "client_identity": client,
                "certificate_verified": True,
                "revocation_check": "PASSED"
            })

        else:
            self.send_json(404, {"error": "Endpoint not found"})

    def do_POST(self):
        path = urlsplit(self.path).path

        if path != "/api/reports":
            self.send_json(404, {"error": "Endpoint not found"})
            return

        client = self.get_authenticated_client()

        if not client:
            self.send_json(401, {"error": "Client certificate required"})
            return

        try:
            if self.headers.get("Transfer-Encoding"):
                self.send_json(400, {
                    "error": "Transfer-Encoding is not supported"
                })
                return

            raw_length = self.headers.get("Content-Length")

            if raw_length is None:
                self.send_json(411, {
                    "error": "Content-Length header required"
                })
                return

            try:
                length = int(raw_length)
            except (TypeError, ValueError):
                self.send_json(400, {
                    "error": "Invalid Content-Length"
                })
                return

            if length <= 0:
                self.send_json(400, {
                    "error": "Report body must not be empty"
                })
                return

            if length > MAX_BODY_SIZE:
                self.send_json(413, {
                    "error": "Report exceeds maximum allowed size"
                })
                return


            if self.headers.get_content_type() != "application/json":
                self.send_json(415, {
                    "error": "Content-Type must be application/json"
                })
                return

            raw_data = self.rfile.read(length)
            report = json.loads(raw_data)

            if not isinstance(report, dict):
                raise ValueError("JSON must be an object")

            required = ["patient_ref", "test_type", "result", "report_date"]

            if not all(
                isinstance(report.get(field), str)
                and 0 < len(report[field].strip()) <= 200
                for field in required
            ):
                self.send_json(400, {
                    "error": "Missing or invalid report fields",
                    "required_fields": required
                })
                return

            # Validate the actual calendar date (YYYY-MM-DD).
            try:
                parsed_date = datetime.strptime(
                    report["report_date"], "%Y-%m-%d"
                ).date()

                if parsed_date.isoformat() != report["report_date"]:
                    raise ValueError("Invalid date format")

            except ValueError:
                self.send_json(400, {
                    "error": "Invalid report_date. Use a valid YYYY-MM-DD date."
                })
                return

            report_id = str(uuid.uuid4())

            saved_report = {
                "report_id": report_id,
                "received_at": datetime.now(timezone.utc).isoformat(),
                "submitted_by": client,
                "report": {
                    field: report[field].strip()
                    for field in required
                }
            }

            REPORT_DIR.mkdir(parents=True, exist_ok=True)

            output = REPORT_DIR / f"{report_id}.json"
            output.write_text(
                json.dumps(saved_report, indent=4),
                encoding="utf-8"
            )

            self.send_json(201, {
                "status": "SUCCESS",
                "message": "Diagnostic report received securely",
                "report_id": report_id,
                "submitted_by": client
            })

        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            self.send_json(400, {"error": "Invalid JSON report"})

        except OSError:
            self.send_json(500, {"error": "Report storage failed"})

    def log_message(self, format, *args):
        print("[HTTPS]", format % args)


def main():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    # Allow only modern TLS 1.2 cipher suites.
    # Excludes legacy CBC and static RSA key-exchange ciphers.
    context.set_ciphers(
        "ECDHE+AESGCM:ECDHE+CHACHA20"
    )

    # Mutual TLS: client certificate is mandatory
    context.verify_mode = ssl.CERT_REQUIRED

    # Server certificate and private key
    context.load_cert_chain(
        SERVER_CERT,
        SERVER_KEY,
        password=lambda: getpass.getpass(
            "Server private key passphrase: "
        )
    )

    # Trusted Root CA
    context.load_verify_locations(cafile=ROOT_CA)

    # Issuing CA CRL
    context.load_verify_locations(cafile=ISSUING_CRL)
    context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF

    server = HTTPServer(("127.0.0.1", 8443), SecureHandler)
    server.socket = context.wrap_socket(
        server.socket,
        server_side=True
    )

    print("Dhrubotara Secure API running on port 8443")
    print("TLS: ENABLED")
    print("Client certificate authentication: REQUIRED")
    print("CRL verification: ENABLED")
    print("GET  /api/health")
    print("GET  /api/client")
    print("POST /api/reports")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
