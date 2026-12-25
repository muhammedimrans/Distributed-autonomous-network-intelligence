"""The website of the lab. GET /N answers with N bytes, POST takes a body.
Port 80 is HTTP, port 443 the same over TLS 1.3 with a certificate of its own."""
import asyncio, ssl, sys

async def serve(reader, writer):
    try:
        while True:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin1").lower()
            if "expect: 100-continue" in head:
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            for line in head.split("\r\n"):
                if line.startswith("content-length:"):
                    left = int(line.split(":")[1])
                    while left > 0:
                        got = await reader.read(min(left, 65536))
                        if not got: return
                        left -= len(got)
            path = head.split(" ")[1].strip("/")
            size = int(path) if path.isdigit() else 0
            writer.write(f"HTTP/1.1 200 OK\r\ncontent-length: {size}\r\n\r\n".encode() + b"x" * size)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
        pass
    finally:
        writer.close()

async def main():
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(sys.argv[1])
    await asyncio.start_server(serve, "0.0.0.0", 80)
    await asyncio.start_server(serve, "0.0.0.0", 443, ssl=tls)
    await asyncio.Event().wait()

asyncio.run(main())
