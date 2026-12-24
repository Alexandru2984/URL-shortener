# Operations and safe rollout

The application binds to `127.0.0.1` by default. NGINX is the only public edge;
Cloudflare should proxy to that edge and NGINX must have its Cloudflare real-IP
configuration enabled before applying request limits. The supplied vhost also
requires a global `$from_cloudflare_origin` map that accepts only Cloudflare
TCP ranges (and loopback for local health checks); this prevents direct-to-origin
requests and forged `CF-Connecting-IP` values. Keep the Cloudflare ranges
current.

## Configuration

Use an API-key file in production, not an `Environment=API_KEY=...` line in a
systemd unit. The application accepts printable ASCII keys up to 1023 bytes and
rejects files that are world-readable or writable by group/others.

```sh
sudo install -d -m 0750 -o root -g shortener /etc/shortener
sudo install -m 0640 -o root -g shortener /dev/null /etc/shortener/api_key
sudo install -m 0640 -o root -g shortener /dev/null /etc/shortener/analytics_hmac_key
sudoedit /etc/shortener/api_key
sudoedit /etc/shortener/analytics_hmac_key
sudo install -m 0640 -o root -g shortener deploy/systemd/shortener.env.example /etc/shortener/shortener.env
```

Create a dedicated `shortener` service user and install the binary at
`/opt/shortener/bin/shortener`. The unit template keeps mutable SQLite data in
`/var/lib/shortener`, outside the release directory. Use a system account with
no login shell, make `/opt/shortener` root-owned and immutable to the service,
then migrate the database with SQLite's `.backup` command while the old service
is stopped. Give the service account ownership only of `/var/lib/shortener`
(including its `logs/` directory); keep `/etc/shortener` and its secret files
root-owned and group-readable only by `shortener`.

For the current checkout-based deployment, use
`deploy/systemd/shortener.in-place.service` first. It removes secrets from the
unit while retaining the existing user and paths; move to the dedicated-service
template on the next release migration.

### Public creation

`PUBLIC_SHORTEN=1` lets anyone create links and notes. Each request needs a solved
proof-of-work challenge. Limits: 20 creations a minute and 50 a day per client (IPv6 clients
count per /64), 300 an hour for the site. Anonymous links end within a year and cannot use
routing or tags.

Visitors can report a link. The reports are in the admin page, and nothing is sent to the
operator, so look there regularly or watch `shortener_open_reports` on `/metrics`. Until a
report is dismissed, an anonymous link behaves as follows:

- one or two open reports: visitors see the destination and a warning first;
- three, from different networks: the link is closed;
- links created with a token are not affected, because anyone can send reports.

A link disabled from the admin page cannot be switched on again by its owner. To stop anonymous
creation, set `PUBLIC_SHORTEN=0` and restart the service; existing links keep working.

A public shortener attracts phishing. Before enabling it, decide who reads the reports, and
consider a dedicated domain: blocklists can affect the parent domain. Anonymous links cannot
point to a bare IP address or to another shortener, and should run with the phishing list below.

### Phishing list

`THREAT_LIST_FILE` names a text file with one host per line. The service loads it at startup,
checks it for changes every minute, and keeps an 8-byte hash per name. The bundled timer fills
it from [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) (MIT
license, about 390,000 names) every six hours:

```sh
sudo install -m 0755 deploy/shortener-threats /usr/local/sbin/shortener-threats
sudo install -m 0640 -g shortener deploy/threats-allow.txt /etc/shortener/threats-allow.txt
sudo install -m 0644 deploy/systemd/shortener-threats.service deploy/systemd/shortener-threats.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start shortener-threats.service
sudo systemctl enable --now shortener-threats.timer
```

Then set `THREAT_LIST_FILE=/var/lib/shortener-threats/domains.txt` and restart the service.
The job runs without access to the database or the secrets. It reads the published SHA-256
first, downloads the list from the project's GitHub repository only when that changed, and
refuses a file that does not match or is much smaller than the previous one. After a failure
the previous list stays in use. Do not point it at `phish.co.za`: volunteers pay for that
server, it refuses frequent downloads, and its file differs from the published checksum.

The list has false positives: on the day it was added it named `gravatar.com` and
`sites.google.com`. Add such names to `/etc/shortener/threats-allow.txt`; they take effect at
the next refresh. For the same reason the list never disables a link made with a token. It
files a report instead, which appears in the admin page. `/metrics` exposes the number of
names and the time of the last update.

## Upgrading from version 2

The database is upgraded at startup. New columns and tables are added, and the `rate_limit`
table, which held raw visitor addresses, is dropped. The previous binary still runs on an
upgraded database, so a rollback only needs the old binary. Behavior that changes:

- Only tags named `bio-<name>` appear on `/bio/<name>`. Other tags became private.
- Snapshots use version 2 and contain password hashes. Store them like a database backup.
  Protected links from a version 1 snapshot, which has no hash, are restored disabled.
- `/og/<slug>.svg` redirects to the PNG card.
- `X-Real-IP` is trusted only when the connection comes from loopback.

The build needs `zlib1g-dev`. Install the updated NGINX snippet and vhost together: the
application now owns `Cache-Control` and `Cross-Origin-Resource-Policy`. The old vhost keeps
working, but disables caching, blocks badges on other sites and limits snapshots to 8 KB.
Compare the vhost with the installed one first; local additions, such as analytics hosts in
the Content-Security-Policy, are not in the template.

Cloudflare's "Browser Cache TTL" setting raises shorter lifetimes, so click badges can lag by
that time. Choose "Respect Existing Headers" to keep the lifetimes set by the application.

## Rollout checklist

1. Run `make check && make test-sanitize && make` from the release checkout.
2. Make a consistent SQLite backup before restarting; use SQLite's backup
   command, not a raw file copy while WAL is active.
3. Install the systemd and NGINX templates. Install
   `deploy/nginx/shortener-rate-limit.conf` in NGINX's `http` context and
   `deploy/nginx/shortener-proxy.conf` as `/etc/nginx/snippets/shortener-proxy.conf`.
   Confirm that the Cloudflare real-IP and origin-guard maps are loaded in the
   NGINX `http` context before installing the vhost.
4. Run `sudo nginx -t` and `sudo systemctl daemon-reload` before any reload.
5. Restart `shortener`, then validate both `http://127.0.0.1:8086/health` and
   `https://c.micutu.com/health`.
6. Confirm the service listens only on loopback with `ss -lntp` and verify
   there is exactly one value for each security response header.
7. After moving to the dedicated-service unit, run
   `systemd-analyze security shortener` and keep the runtime state out of the
   checkout and home directory.

The API key previously lived in a readable unit file. Rotate it during the
rollout, then update every legitimate client key once. Do not place the new key
in a URL, shell history, Git, or frontend storage.

`ANALYTICS_HMAC_KEY_FILE` must be a separate, stable random secret. It turns a
visitor address into an irreversible keyed identifier before storage, allowing
the unique-visitor counter to work without retaining raw addresses. If it is
missing, visits are counted but unique-visitor counts are intentionally omitted.

## Backups and recovery

Keep encrypted, access-controlled backups and test restoration periodically.
For this service, back up the SQLite database with `sqlite3`'s `.backup`
operation and retain enough history to recover accidental link deletion. The
database is intentionally excluded from Git.
