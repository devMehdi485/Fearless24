"""The outer door: how many connections one address may hold open, and how long somebody may stand in it without
saying what they want. Without it, a few hundred connections that send one letter a minute keep a site busy."""
import asyncio

import h11
from uvicorn.protocols.http.h11_impl import H11Protocol

from . import config


def protocol(gateway):
    class Door(H11Protocol):
        waiting = None

        def connection_made(self, transport):
            super().connection_made(transport)
            if not gateway.enter(transport):
                transport.abort()
                return
            self._wait()

        def _wait(self):
            if self.waiting is None:
                self.waiting = asyncio.get_running_loop().call_later(config.HEADER_SECONDS, self._give_up)

        def _done(self):
            if self.waiting:
                self.waiting.cancel()
                self.waiting = None

        def _give_up(self):
            self.waiting = None
            if self.conn.their_state is h11.IDLE:  # still no complete request
                self.transport.close()

        def data_received(self, data):
            super().data_received(data)
            if self.conn.their_state is h11.IDLE and self.conn.trailing_data[0]:
                self._wait()
            else:
                self._done()

        def handle_websocket_upgrade(self, event):
            self._done()
            super().handle_websocket_upgrade(event)  # from here on the live connection counts itself out

        def connection_lost(self, error):
            self._done()
            gateway.leave(self.transport)
            super().connection_lost(error)

    return Door
