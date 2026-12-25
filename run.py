"""Starts Fearless24, or manages the accounts of its console.

python run.py                      protects the site from .env, or the demo shop
python run.py add-user NAME        creates an account, or gives it a new password. --viewer: may look, not decide
python run.py remove-user NAME
python run.py users
"""
import argparse
import asyncio
import atexit
import getpass
import logging
import os
import queue
import sys
from logging.handlers import QueueHandler, QueueListener


def accounts(command, name, viewer):
    from fearless import config
    from fearless.accounts import AccountError, Accounts
    from fearless.store import Store

    config.DATA.mkdir(parents=True, exist_ok=True)
    store = Store(config.DATA / "fearless.db")
    book = Accounts(store)
    try:
        if command == "users":
            print("\n".join(f"{user['name']}  {user['role']}" for user in book.list()) or "No accounts. The console is open on this computer only.")
        elif command == "remove-user":
            book.remove(name)
            print(f"Removed {name}.")
        else:
            password = getpass.getpass(f"Password for {name}: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
            if sys.stdin.isatty() and getpass.getpass("Once more: ") != password:
                raise AccountError("The two passwords differ")
            book.add(name, password, "viewer" if viewer else "admin")
            print(f"{name} can sign in now.")
    except AccountError as error:
        raise SystemExit(str(error))
    finally:
        store.close()


if __name__ == "__main__":
    os.umask(0o077)  # what is written here holds visitors' requests, so no other account of this server may read it
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", nargs="?", choices=("add-user", "remove-user", "users"))
    parser.add_argument("name", nargs="?")
    parser.add_argument("--viewer", action="store_true")
    options = parser.parse_args()
    if options.command in ("add-user", "remove-user") and not options.name:
        parser.error("a name is missing")
    if options.command:
        accounts(options.command, options.name, options.viewer)
    else:
        from fearless.system import serve

        logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(name)s: %(message)s")
        # The log goes to a disk too, and no visitor may wait for that one either.
        root, lines = logging.getLogger(), queue.SimpleQueue()
        listener = QueueListener(lines, *root.handlers)
        root.handlers = [QueueHandler(lines)]
        listener.start()
        atexit.register(listener.stop)
        try:
            asyncio.run(serve())
        except KeyboardInterrupt:
            pass
