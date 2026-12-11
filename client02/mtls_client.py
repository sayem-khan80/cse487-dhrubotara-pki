import ssl
import socket
import getpass

ROOT_CA = "root-ca/certs/root-ca.cert.pem"
CLIENT_CERT = "client02/certs/client02.fullchain.pem"
CLIENT_KEY = "client02/private/client02.key.pem"

context = ssl.create_default_context(
    ssl.Purpose.SERVER_AUTH,
    cafile=ROOT_CA
)

context.minimum_version = ssl.TLSVersion.TLSv1_2

context.load_cert_chain(
    certfile=CLIENT_CERT,
    keyfile=CLIENT_KEY,
    password=lambda: getpass.getpass("Client private key passphrase: ")
)

print("Connecting to Dhrubotara Diagnostics...")

with socket.create_connection(("127.0.0.1", 8443)) as raw_socket:
    with context.wrap_socket(
        raw_socket,
        server_hostname="portal.dhrubotara.test"
    ) as secure_socket:

        print("\nTLS connection established!")
        print("TLS version:", secure_socket.version())
        print("Cipher:", secure_socket.cipher()[0])

        request = (
            "GET / HTTP/1.1\r\n"
            "Host: portal.dhrubotara.test\r\n"
            "Connection: close\r\n\r\n"
        )

        secure_socket.sendall(request.encode())

        response = b""
        while True:
            data = secure_socket.recv(4096)
            if not data:
                break
            response += data

        print("\n===== SERVER RESPONSE =====")
        print(response.decode())
