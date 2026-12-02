"""Loopback HTTPS edge for the Linux WebSocket publication fixture."""
import asyncio
import ssl
import sys


async def serve():
    async def connection(reader, writer):
        downstream = None
        try:
            peer, downstream = await asyncio.open_connection("127.0.0.1", int(sys.argv[1]))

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
    context.load_cert_chain(sys.argv[2], sys.argv[3])
    async with await asyncio.start_server(connection, "127.0.0.1", 0, ssl=context) as server:
        print(server.sockets[0].getsockname()[1], flush=True)
        await server.serve_forever()


asyncio.run(serve())
