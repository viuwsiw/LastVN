"""Loopback integration test. Python 3.11+, aioquic==1.3.0, openssl, Xray."""

import asyncio, sys, tempfile, subprocess
from pathlib import Path
from test_udp_policy import udp_lab


async def run(binary):
    from aioquic.asyncio import serve, connect
    from aioquic.quic.configuration import QuicConfiguration

    with tempfile.TemporaryDirectory() as t, udp_lab(binary) as (targets, de, ru, _):
        cert, key = [str(Path(t) / name) for name in ("cert", "key")]
        subprocess.run(
            [
                "openssl",
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-x509",
                "-days",
                "1",
                "-subj",
                "/CN=media.test",
                "-addext",
                "subjectAltName=DNS:media.test,DNS:example.ru",
                "-keyout",
                key,
                "-out",
                cert,
            ],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        config = QuicConfiguration(is_client=False, alpn_protocols=["test"])
        config.load_cert_chain(cert, key)

        def echo(label):
            def handler(reader, writer):
                writer.write(label)
                writer.write_eof()

            return handler

        def client(host):
            c = QuicConfiguration(
                is_client=True,
                cafile=cert,
                server_name=host,
                alpn_protocols=["test"],
                idle_timeout=12 if host == "media.test" else 2,
            )
            return connect(*targets[host], configuration=c)

        async def check(conn, expected):
            r, w = await conn.create_stream()
            w.write(b"ping")
            w.write_eof()
            assert await asyncio.wait_for(r.read(), 2) == expected

        addr = ru.getsockname()
        deaddr = de.getsockname()[:2]
        de.close()
        ru.close()
        de_srv = await serve(*deaddr, configuration=config, stream_handler=echo(b"DE"))

        async def start():
            return await serve(*addr, configuration=config, stream_handler=echo(b"RU"))

        ru_srv = await start()
        try:
            async with client("media.test") as media:
                async with client("example.ru") as local:
                    await asyncio.gather(check(media, b"DE"), check(local, b"RU"))
                ru_srv.close()
                await asyncio.sleep(0.1)
                try:
                    async with client("example.ru"):
                        raise AssertionError("RU unexpectedly connected")
                except ConnectionError:
                    pass
                await check(media, b"DE")
                ru_srv = await start()
                async with client("example.ru") as local:
                    await asyncio.gather(check(media, b"DE"), check(local, b"RU"))
            print("QUIC RU_V4 DE_V6 RU_FAIL_CLOSED DE_STREAM_ALIVE RECOVERY_OK")
        finally:
            de_srv.close()
            ru_srv.close()


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run without -O")
    asyncio.run(asyncio.wait_for(run(sys.argv[1]), 20))
