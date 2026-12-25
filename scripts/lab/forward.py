"""127.0.0.1:8096 to the authority: the client accepts a plain http:// directory
only on the loopback address."""
import asyncio, sys

async def copy(r, w):
    try:
        while data := await r.read(65536):
            w.write(data); await w.drain()
    except OSError: pass
    finally: w.close()

async def serve(r, w):
    try: r2, w2 = await asyncio.open_connection(sys.argv[1], 8096)
    except OSError: return w.close()
    await asyncio.gather(copy(r, w2), copy(r2, w))

async def main():
    await asyncio.start_server(serve, "127.0.0.1", 8096)
    await asyncio.Event().wait()
asyncio.run(main())
