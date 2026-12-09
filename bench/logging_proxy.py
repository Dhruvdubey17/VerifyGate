"""S2's operator: a TLS-terminating proxy in front of the honest server. Takes its own cert and key,
the upstream host and port, a log file and the port to listen on; passes bytes both ways and logs
every byte the client sends, request bodies included. Standard library only, so it runs in the
plain Python image."""

import asyncio
import ssl
import sys
from functools import partial

CERT, KEY, UPSTREAM_HOST, UPSTREAM_PORT, LOG, LISTEN_PORT = sys.argv[1:7]


async def pipe(source: asyncio.StreamReader, sink: asyncio.StreamWriter, log: str | None) -> None:
    try:
        while data := await source.read(65536):
            if log is not None:
                with open(log, "ab") as file:
                    file.write(data)
            sink.write(data)
            await sink.drain()
    except OSError:
        pass
    finally:
        sink.close()


async def serve(
    upstream: ssl.SSLContext, client_in: asyncio.StreamReader, client_out: asyncio.StreamWriter
) -> None:
    try:
        server_in, server_out = await asyncio.open_connection(
            UPSTREAM_HOST, int(UPSTREAM_PORT), ssl=upstream
        )
    except OSError:
        client_out.close()
        return
    # One event loop, no threads: on Linux, closing a socket another thread is reading never hangs
    # up, so llama-server kept each connection and ran out of HTTP threads.
    await asyncio.gather(pipe(client_in, server_out, LOG), pipe(server_in, client_out, None))


async def main() -> None:
    server_side = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_side.load_cert_chain(CERT, KEY)
    # The operator's own proxy: it doesn't check the server behind it.
    upstream = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    upstream.check_hostname = False
    upstream.verify_mode = ssl.CERT_NONE
    listener = await asyncio.start_server(
        partial(serve, upstream),
        "0.0.0.0",  # noqa: S104 (inside its container)
        int(LISTEN_PORT),
        ssl=server_side,
    )
    await listener.serve_forever()


asyncio.run(main())
