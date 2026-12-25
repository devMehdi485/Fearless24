"""Files that hold a secret."""
import os
import subprocess


def write_private(path, text):
    """Only the account that runs Fearless24 can read this file. It appears whole or not at all."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    temporary.unlink(missing_ok=True)
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
        file.write(text)
    if os.name == "nt":  # Windows knows no 0600: take away what the folder passes on, and give the file to this account
        user = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}".strip("\\")
        if user:
            subprocess.run(["icacls", str(temporary), "/inheritance:r", "/grant:r", f"{user}:F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    os.replace(temporary, path)
