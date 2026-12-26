"""Starts other programs, such as Docker.

asyncio in Python 3.12 never returns when a task is cancelled while it starts a program: it waits for the end of pipes that
do not stand yet. Fearless24 cancels what is under way when it stops, so it could hang there. Here a start is finished
first and only then given up, and nobody waits for it longer than a moment."""
import asyncio

MOMENT = 1  # seconds


async def start(*command, **options):
    """Like asyncio.create_subprocess_exec, but can be cancelled at any time."""
    starting = asyncio.ensure_future(asyncio.create_subprocess_exec(*command, **options))
    asyncio._unregister_task(starting)  # otherwise asyncio.run() waits for it at the end
    given_up = False
    while not starting.done():
        try:
            await asyncio.wait({starting}, timeout=MOMENT if given_up else None)
        except asyncio.CancelledError:
            given_up = True
            continue
        if given_up:
            break
    if not given_up:
        return starting.result()
    if not starting.done():  # asyncio has killed the program and now waits for ever
        starting._log_destroy_pending = False
    elif not starting.cancelled() and not starting.exception():
        process = starting.result()
        if process.returncode is None:
            process.kill()
        ended = asyncio.ensure_future(process.wait())
        await asyncio.wait({ended}, timeout=MOMENT)
        ended.cancel()
    raise asyncio.CancelledError
