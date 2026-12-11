import ssl
import json
import getpass
from http.server import HTTPServer, BaseHTTPRequestHandler

ROOT_CA = "root-ca/certs/root-ca.cert.pem"
ISSUING_CRL = "issuing-ca/crl/issuing-ca.crl.pem"

SERVER_CERT = "server/certs/server.fullchain.pem"
SERVER_KEY = "server/private/server.key.pem"


class SecureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        client_cert = self.connection.getpeercert()

        response = {
            "status": "SUCCESS",
            "message": "Secure connection to Dhrubotara Diagnostics",
            "client_certificate_verified": True,
            "client_identity": client_cert.get("subject", []),
            "revocation_check": "PASSED"
        }

        body = json.dumps(response, indent=4).encode()

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        print("[HTTPS]", format % args)


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

context.minimum_version = ssl.TLSVersion.TLSv1_2
context.verify_mode = ssl.CERT_REQUIRED

# Server certificate and private key
context.load_cert_chain(
    SERVER_CERT,
    SERVER_KEY,
    password=lambda: getpass.getpass("Server private key passphrase: ")
)

# Trusted Root CA
context.load_verify_locations(cafile=ROOT_CA)

# Issuing CA Certificate Revocation List
context.load_verify_locations(cafile=ISSUING_CRL)

# Check whether the client's certificate has been revoked
context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF

server = HTTPServer(("127.0.0.1", 8443), SecureHandler)
server.socket = context.wrap_socket(server.socket, server_side=True)

print("Dhrubotara mTLS Server running on port 8443")
print("Client certificate authentication: REQUIRED")
print("CRL verification: ENABLED")

try:
    server.serve_forever()
except KeyboardInterrupt:
    print("\nServer stopped.")
finally:
    server.server_close()