"""Loopback HTTPS edge for the Linux WebSocket publication fixture."""
import asyncio
import os
import ssl
import sys
import time

# PROBE ONLY: start late, as a slow interpreter start would.
time.sleep(float(os.environ.get("YIP_PROBE_EDGE_DELAY", "0")))


async def serve():
    async def connection(reader, writer):
        downstream = None
        try:
            peer, downstream = await asyncio.open_connection("127.0.0.1", int(sys.argv[2]))

            async def pipe(source, dest):
                while block := await source.read(65536):
                    dest.write(block)
                    await dest.drain()

            tasks = [asyncio.create_task(pipe(reader, downstream)),
                     asyncio.create_task(pipe(peer, writer))]
            _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        except OSError:
            pass
        finally:
            writer.close()
            if downstream is not None:
                downstream.close()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(sys.argv[3], sys.argv[4])
    async with await asyncio.start_server(connection, "127.0.0.1", int(sys.argv[1]), ssl=context) as server:
        await server.serve_forever()


asyncio.run(serve())
