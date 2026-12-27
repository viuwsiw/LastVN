"""Experimental WSS reconnect policy. The caller owns a single session per attempt."""
import asyncio
import random

from aiohttp import ClientError, ClientSSLError


async def reconnect(once, *, initial=0.25, maximum=5.0, healthy=15):
    loop = asyncio.get_running_loop()
    backoff = initial
    while True:
        started = loop.time()
        try:
            await once()
        except ClientSSLError:
            # Certificate errors stay visible to the supervisor. Never bypass TLS.
            raise
        except (OSError, ClientError, asyncio.TimeoutError):
            pass
        if loop.time()-started >= healthy:
            backoff = initial
        await asyncio.sleep(random.uniform(0.8, 1.0)*backoff)
        backoff = min(maximum, backoff*2)
