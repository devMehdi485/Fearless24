# Put Fearless24 in front of a site

Visitors reach a web server with a certificate, it hands them to Fearless24, and Fearless24 hands them to the site:

```
visitor ── HTTPS ──> Caddy or nginx ──> Fearless24 ──> your site
```

**What was tried:** all of it on one computer, in containers: this image with this compose file behind Caddy, the nginx settings that the console shows, and the systemd service below on Debian 13. `tests/test_server.py` and `tests/test_systemd.py` do it again. **What was not:** a rented server, a public domain with a certificate from Let's Encrypt, and real visitors. Go through the [checks](#check-it-before-visitors-arrive) below before you rely on it.

## 1. Choose how to run it

| | Next to Docker | Inside Docker |
|---|---|---|
| Stops attacks, watches the code, writes fixes | yes | yes |
| **Proves** a fix by attacking your project before and after | yes | no, pull requests are drafts that say "not tested" |
| **Auto-patch** merges proven fixes by itself | yes | no, only rules go live by themselves |
| Good for | a server of its own | a quick start |

Proving a fix means starting containers. A container that may do that controls the whole server, so the image does not ask for it.

### Next to Docker, on Linux

```bash
sudo useradd --system --create-home --home-dir /opt/fearless24 fearless24
sudo usermod -aG docker fearless24        # only on a server that does nothing else: this right equals root
sudo -u fearless24 git clone https://github.com/devMehdi485/Fearless24.git /opt/fearless24/app
cd /opt/fearless24/app
sudo -u fearless24 python3 -m venv .venv
sudo -u fearless24 .venv/bin/pip install -r requirements.txt
sudo -u fearless24 cp .env.example .env   # set DEMO=0, see the list below
sudo -u fearless24 .venv/bin/python run.py add-user NAME
```

`/etc/systemd/system/fearless24.service`:

```ini
[Unit]
Description=Fearless24
After=network-online.target docker.service
Wants=network-online.target

[Service]
User=fearless24
WorkingDirectory=/opt/fearless24/app
ExecStart=/opt/fearless24/app/.venv/bin/python run.py
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/opt/fearless24
PrivateTmp=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

### Inside Docker

```bash
cp .env.example .env
docker compose run --rm fearless24 python run.py add-user NAME
docker compose up -d --build fearless24 caddy
```

Caddy gets a certificate for each domain that you add in the console. It needs ports 80 and 443.

## 2. Settings that matter

All settings are explained in [.env.example](../.env.example).

| Setting | Value | Why |
|---|---|---|
| `DEMO` | `0` | No demo shop. It is vulnerable on purpose |
| `TRUSTED_PROXIES` | the address of your web server | Otherwise all visitors look like one, and one attacker locks out everybody |
| `CONSOLE_TWO_FACTOR` | `1` | A stolen password alone does not open the console |
| `FAIL_CLOSED` | `1` for a bank, `0` for a shop | Whether a request passes that a defect in Fearless24 left unchecked |
| `AUDIT_KEY_FILE` | a file on another disk | Whoever can write to the database cannot rewrite the log of decisions |
| `EVENT_LOG` | a file your SIEM reads | One line of JSON for each suspicious request and decision |
| `ALERT_WEBHOOK` | Slack, Discord or your own | A person hears about it |
| `CADDYFILE` | a folder Caddy may read | The data folder is closed to every other account |

## 3. Reach the console

It listens on the server itself only. From your computer:

```bash
ssh -L 9000:127.0.0.1:9000 YOUR-SERVER
```

Then open http://127.0.0.1:9000.

## 4. Add a site

**Sites → Protect a site** asks for three things: the repository, the address, and whether to watch or to protect at first. It then opens a gate on a port of its own, reads the code, and shows what to paste into Caddy, nginx and your DNS.

For the repository, make a [fine-grained token](https://github.com/settings/personal-access-tokens) for that one repository with *Contents: read and write* and *Pull requests: read and write*. It never pushes to your main branch. In protect mode with **Auto-patch**, which is the default, it merges the pull requests of proven fixes through GitHub, once the repository's own checks have passed. The rules of the repository stay in force: protect the branch and ask for a review if somebody shall look first, or switch the console to **Human approval**.

## 5. Close the side door

The site must accept connections from Fearless24 only. If its old address still answers the internet, attackers go around everything here. Bind the site to a private address, or let the firewall accept Fearless24's address only.

## Check it before visitors arrive

1. `curl -I https://YOUR-DOMAIN` answers with your site.
2. `curl "https://YOUR-DOMAIN/?q=%27%20UNION%20SELECT%20password%20FROM%20users--"` appears in the console. In protect mode it gets 403.
3. The console shows **your own** address for these requests, not the web server's. If not, correct `TRUSTED_PROXIES`.
4. The old address of the site does not answer from outside.
5. Sign in, upload a file, pay with a test card, and use whatever keeps a connection open.
6. Stay in **Observe** for a week. Go through what would have been stopped, mark false alarms, then switch to **Protect**.

## Keep it running

- **It is one process for each site.** When it ends, it starts again by itself. On Linux its port stays open meanwhile, so visitors wait two to five seconds and get their page. If it is not back after 30 seconds, they get an error. A request that is being answered at that moment is lost, and so are live connections. Two processes do not share what they know, so a second one is a cold spare, not a partner.
- **When all of Fearless24 restarts,** for an update, Caddy holds visitors back for up to 30 seconds. nginx cannot do that, and answers 502 for some seconds.
- **To go around it in an emergency,** point the web server at the site directly. Keep that configuration ready.
- **Back up** every day, while it runs. Do not copy the data folder by hand: a database can be caught in the middle of a change.

  ```bash
  sudo -u fearless24 .venv/bin/python run.py backup /opt/fearless24/$(date +%F).tar.gz                        # next to Docker
  (umask 077; docker compose exec -T fearless24 python run.py backup - > fearless24-$(date +%F).tar.gz)      # inside Docker
  ```

  The copy holds the rules, the accounts, the log of decisions with its key, and the GitHub token, so treat it like a password and keep it on another machine. It does not hold `.env`, nor a key that `AUDIT_KEY_FILE` puts elsewhere.
- **To come back from a copy,** set up Fearless24 as above without starting it, with an empty data folder, and bring back `.env`. Then:

  ```bash
  sudo -u fearless24 .venv/bin/python run.py restore COPY.tar.gz                   # next to Docker
  docker compose run --rm -T fearless24 python run.py restore - < COPY.tar.gz      # inside Docker
  ```

  It says whether the log of decisions is intact. Try this once before you need it.
- **Leave room on the disk.** When it is full or hangs, the site stays protected and nobody waits. What happens is written down once the disk answers again, and the console says so. Whatever is not written by then is lost if the program ends.
- **Watch** `/healthz` on the console's port.
