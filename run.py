"""Starts Fearless24: the protected shop, the decoy, the agents and the dashboard."""
import asyncio
import logging

from fearless.system import serve

if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(name)s: %(message)s")
    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        pass
