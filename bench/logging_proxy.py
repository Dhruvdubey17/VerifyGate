"""S2's operator: a TLS-terminating proxy in front of the honest server. Takes its own cert and key,
the upstream host and port, and a log file; passes bytes both ways and logs every byte the client
sends, request bodies included. Standard library only, so it runs in the plain Python image."""

import socket
import ssl
import sys
import threading

CERT, KEY, UPSTREAM_HOST, UPSTREAM_PORT, LOG = sys.argv[1:6]


def pipe(source: ssl.SSLSocket, sink: ssl.SSLSocket, log_path: str | None) -> None:
    try:
        while data := source.recv(65536):
            if log_path is not None:
                with open(log_path, "ab") as log:
                    log.write(data)
            sink.sendall(data)
    except OSError:
        pass
    finally:
        sink.close()


def serve(client: socket.socket, server_side: ssl.SSLContext, upstream: ssl.SSLContext) -> None:
    try:
        tls_client = server_side.wrap_socket(client, server_side=True)
        raw = socket.create_connection((UPSTREAM_HOST, int(UPSTREAM_PORT)))
        tls_upstream = upstream.wrap_socket(raw, server_hostname=UPSTREAM_HOST)
    except OSError:
        client.close()
        return
    threading.Thread(target=pipe, args=(tls_upstream, tls_client, None), daemon=True).start()
    pipe(tls_client, tls_upstream, LOG)


def main() -> None:
    server_side = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_side.load_cert_chain(CERT, KEY)
    # The operator's own proxy: it doesn't check the server behind it.
    upstream = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    upstream.check_hostname = False
    upstream.verify_mode = ssl.CERT_NONE
    listener = socket.create_server(("0.0.0.0", 8443))  # noqa: S104 (inside its container)
    while True:
        client, _ = listener.accept()
        threading.Thread(target=serve, args=(client, server_side, upstream), daemon=True).start()


main()
