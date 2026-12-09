"""S2's logging proxy, run as its own process between a test client and a test upstream."""

import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from verifygate.devevidence import dev_cert

PROXY = Path(__file__).parent.parent / "bench" / "logging_proxy.py"


def test_the_proxy_logs_what_the_client_sends_and_hangs_up_on_the_server_when_the_client_does(
    tmp_path: Path,
) -> None:
    key, cert = dev_cert(Ed25519PrivateKey.generate(), "00" * 32)
    (tmp_path / "key.pem").write_bytes(key)
    (tmp_path / "crt.pem").write_bytes(cert)
    server_side = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_side.load_cert_chain(tmp_path / "crt.pem", tmp_path / "key.pem")
    server_side.options |= ssl.OP_IGNORE_UNEXPECTED_EOF
    client_side = ssl.create_default_context(cafile=tmp_path / "crt.pem")
    upstream = socket.create_server(("127.0.0.1", 0))
    upstream.settimeout(5)
    with socket.create_server(("127.0.0.1", 0)) as probe:
        listen_port = probe.getsockname()[1]
    proxy = subprocess.Popen([  # noqa: S603
        sys.executable, str(PROXY), str(tmp_path / "crt.pem"), str(tmp_path / "key.pem"),
        "127.0.0.1", str(upstream.getsockname()[1]), str(tmp_path / "proxy.log"), str(listen_port),
    ])  # fmt: skip
    try:
        for _ in range(50):
            try:
                raw = socket.create_connection(("127.0.0.1", listen_port))
                break
            except ConnectionRefusedError:
                time.sleep(0.1)
        client = client_side.wrap_socket(raw, server_hostname="127.0.0.1")
        client.sendall(b"request with QX7RZ2KD9LM4TP8B")
        server = server_side.wrap_socket(upstream.accept()[0], server_side=True)
        server.settimeout(5)
        assert server.recv(100) == b"request with QX7RZ2KD9LM4TP8B"
        server.sendall(b"answer")
        assert client.recv(100) == b"answer"

        client.close()

        # A connection left open holds one of llama-server's few HTTP threads.
        assert server.recv(100) == b""
        assert (tmp_path / "proxy.log").read_bytes() == b"request with QX7RZ2KD9LM4TP8B"
    finally:
        proxy.kill()
        proxy.wait()
