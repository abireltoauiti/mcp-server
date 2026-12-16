import asyncio
from config import get_settings
from ti_clients import ThreatIntelService

async def main():
    svc = ThreatIntelService.from_settings(get_settings())
    try:
        r = await svc.enrich_ip("8.8.8.8")
        print(r["verdict"], r["score"], r["errors"])
    finally:
        await svc.aclose()

asyncio.run(main())