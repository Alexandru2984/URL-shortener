# C URL shortener

The software behind [c.micutu.com](https://c.micutu.com): short links, QR codes and one-time
secret notes, in one C17 binary with an SQLite database. The web interface is compiled into
the binary. No third-party service is contacted at run time.

## Features

**Links**

- Random, readable (`quiet-otter-482`) or custom endings, with a live availability check.
- End date, start date, click limit (one click included), password, and an optional page that
  shows the destination first.
- A private management link: change the destination, pause or delete without an account.
- Routing by phone, country, UTC hours or a weighted A/B split, plus forwarding of query
  parameters and campaign (UTM) tags.
- Up to 25 links in one request, `Idempotency-Key` for safe retries.
- Bio pages: links tagged `bio-<name>` appear on `/bio/<name>`, with a downloadable contact.

**Safety**

- Link checker: paste any link to see the real site behind it, common tricks in the address
  and whether the site is on a phishing list. Only the host name leaves the browser.
- New links to a listed site are refused. Anonymous links to a site that is listed later stop
  working; the others are reported to the administrator.

**Images**

- QR codes as SVG or PNG for links, Wi-Fi, contacts or any text: colors, shapes and four error
  correction levels (ISO/IEC 18004 versions 1-20, own encoder).
- PNG social cards for every link, and SVG badges with live numbers.

**Notes**

- Encrypted in the browser with AES-256-GCM. The key stays after `#` in the link and never
  reaches the server. A note is deleted when it is read.

**Statistics**

- Visits per day, a weekday and hour map, sources, countries and devices; CSV export.
- Visitor addresses are stored only as a keyed hash. The owner can make statistics private.

**Operation**

- Admin page with links, abuse reports, creator tokens, blocked domains, security log,
  snapshots and diagnostics. Prometheus metrics on `/metrics`.
- Optional public creation without a token, protected by proof of work, limits and reports.
  Reported anonymous links show a warning first and close after three reports.
- Interface in English and Romanian. Public pages have an address per language (`/ro/...`);
  pages of a link follow the browser. The admin page and the API reference are in English.

## Build

Install a C17 compiler and the development packages of libmicrohttpd, SQLite, cJSON, OpenSSL
and zlib. On Debian and Ubuntu:

```sh
sudo apt install build-essential libmicrohttpd-dev libsqlite3-dev libcjson-dev libssl-dev zlib1g-dev cppcheck
make
```

| Command | Purpose |
| --- | --- |
| `make` | Build `bin/shortener` and `bin/shortener-cli` |
| `make test` | Unit, database and HTTP tests |
| `make check` | Tests and `cppcheck` |
| `make test-sanitize` | The same tests under AddressSanitizer and UBSan |
| `make fuzz` | Fuzz the parsers with libFuzzer for a minute, needs clang |
| `node tests/pow_worker.mjs` | Check the browser proof-of-work script |
| `make test-browser` | Interface tests in Chrome, needs Node.js |

Run it locally:

```sh
BASE_URL=http://localhost:8080 API_KEY=$(openssl rand -hex 32) \
ANALYTICS_HMAC_KEY=$(openssl rand -hex 32) PUBLIC_SHORTEN=1 ./bin/shortener
```

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT`, `BIND_ADDRESS` | `8080`, `127.0.0.1` | Listener |
| `BASE_URL` | | Public address without a trailing slash |
| `API_KEY` or `API_KEY_FILE` | required | Administrator key; use the file form in production |
| `ANALYTICS_HMAC_KEY` or `ANALYTICS_HMAC_KEY_FILE` | | Secret that turns visitor addresses into codes |
| `ANALYTICS_RETENTION_DAYS` | `90` | Days that visits are kept |
| `PUBLIC_SHORTEN` | `0` | `1` allows links and notes without a token |

See [docs/OPERATIONS.md](docs/OPERATIONS.md) for deployment and
[docs/audits](docs/audits) for the security audit.

## API

The interactive reference is at `/docs`, and the OpenAPI 3.0 description at `/openapi.json`.

```sh
curl https://c.micutu.com/shorten \
  -H "Content-Type: application/json" \
  -H "X-Creator-Token: csh_your_token" \
  -d '{"url":"https://example.com/spring","custom_slug":"spring","ttl_hours":720}'
```

| Access | Credential |
| --- | --- |
| Create links and notes | `X-Creator-Token`, `X-API-Key`, or a solved challenge when public creation is on |
| Change or delete one link | `X-Manage-Token`, returned once at creation |
| Administration and metrics | `X-API-Key` |

## Command line

```sh
export SHORTENER_HOST=127.0.0.1 SHORTENER_PORT=8086 SHORTENER_API_KEY="csh_your_token"
./bin/shortener-cli shorten https://example.com --slug demo --title "Demo"
./bin/shortener-cli inspect demo
./bin/shortener-cli stats demo
./bin/shortener-cli qr demo demo-qr.svg
```

It speaks plain HTTP, so use it on the server or through an SSH tunnel.

## Source layout

| Path | Contents |
| --- | --- |
| `src/handlers.c` | API routes and request handling |
| `src/http.c`, `src/ratelimit.c`, `src/pow.c` | Responses and credentials, limits, proof of work |
| `src/db.c`, `src/extras.c` | Links, visits, tokens and audit log; notes and reports |
| `src/pages.c`, `src/web.c` | Pages, templates and embedded files |
| `src/qr.c`, `src/png.c`, `src/images.c` | QR encoder, PNG writer, image routes |
| `src/i18n.c`, `web/js/ro.js` | Romanian texts for templates and for scripts; the English text is the key |
| `web/` | Templates, styles, scripts and fonts, embedded by `tools/embed.c` |

The interface uses the Schibsted Grotesk font under the SIL Open Font License
([license](third_party/schibsted-grotesk-OFL.txt)).
