#!/usr/bin/env python3
"""Loopback HTTPS tunnel for the workbench's live integration tests."""

import asyncio

LISTEN_PORT = 8443
ALLOWED_TARGETS = {
    b"api.crossref.org:443": "api.crossref.org",
    b"dashscope.aliyuncs.com:443": "dashscope.aliyuncs.com",
}
HEADER_TIMEOUT = 5
CONNECT_TIMEOUT = 8
IDLE_TIMEOUT = 180


async def send_status(writer, status):
    writer.write(b"HTTP/1.1 " + status + b"\r\n\r\n")
    await writer.drain()


async def relay(reader, writer):
    while chunk := await asyncio.wait_for(reader.read(65536), timeout=IDLE_TIMEOUT):
        writer.write(chunk)
        await asyncio.wait_for(writer.drain(), timeout=IDLE_TIMEOUT)
    if writer.can_write_eof():
        writer.write_eof()


async def handle(client_reader, client_writer):
    upstream_writer = None
    try:
        try:
            header = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), HEADER_TIMEOUT)
            method, authority, version = header.split(b"\r\n", 1)[0].split()
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ValueError):
            await send_status(client_writer, b"400 Bad Request")
            return
        if method != b"CONNECT" or version not in (b"HTTP/1.0", b"HTTP/1.1"):
            await send_status(client_writer, b"405 Method Not Allowed")
            return
        host = ALLOWED_TARGETS.get(authority.lower())
        if host is None:
            await send_status(client_writer, b"403 Forbidden")
            return
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(host, 443), CONNECT_TIMEOUT,
            )
        except (OSError, asyncio.TimeoutError):
            await send_status(client_writer, b"502 Bad Gateway")
            return
        await send_status(client_writer, b"200 Connection Established")
        tasks = (
            asyncio.create_task(relay(client_reader, upstream_writer)),
            asyncio.create_task(relay(upstream_reader, client_writer)),
        )
        try:
            await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        if upstream_writer is not None:
            upstream_writer.close()
        client_writer.close()


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", LISTEN_PORT, limit=8192)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
