# Security audit, 24 December 2026

| | |
| --- | --- |
| Scope | C application, embedded web interface, CLI, NGINX and systemd templates |
| Audited revision | `main` before `c1168cc` |
| Remediated by | `c1168cc`, `dba11d6`, `fae03d8`, `a6f7948`, `6af4c9f` and later commits |
| Method | Full source review; proofs of concept against a local copy; read-only requests to the public site |

No load, write or intrusive test was made against production. "Confirmed" findings were
reproduced on a local instance. "Review" findings come from reading the code.

## Summary

Two findings were rated high, nine medium and eight low. All are fixed. Each confirmed finding
was tested again on the new binary, and most have a regression test.

## Findings

| # | Severity | Finding | Evidence | Fixed in |
| --- | --- | --- | --- | --- |
| 1 | High | Snapshots lost passwords and end dates, so a restored protected link was public | Confirmed | `a6f7948` |
| 2 | High | Password checks blocked the only worker thread. Twelve parallel attempts held `/health` for 5.24 s | Confirmed | `fae03d8` |
| 3 | Medium | The domain blocklist was skipped for `HTTPS://` in capitals and during restore | Confirmed | `c1168cc` |
| 4 | Medium | Any tag published private links on `/bio/<tag>` and in `/api/trends` | Confirmed | `a6f7948` |
| 5 | Medium | A forwarded query could add parameters to the destination (`%26role%3Dadmin`) | Confirmed | `a6f7948` |
| 6 | Medium | Click limits were checked and counted in separate steps | Review | `dba11d6` |
| 7 | Medium | Requests on the shared connection could join a transaction of another request | Review | `dba11d6` |
| 8 | Medium | Raw visitor addresses were stored in the `rate_limit` table | Confirmed | `fae03d8` |
| 9 | Medium | Failed credentials were not limited, and each one added an unbounded log row | Confirmed | `fae03d8` |
| 10 | Medium | `X-Real-IP` was trusted from any peer, which defeats limits if the port is reachable | Review | `fae03d8` |
| 11 | Medium | `POST /unlock` did not check the blocklist | Review | `6af4c9f` |
| 12 | Low | `HEAD`, as sent by chat previews, used up one-click links | Confirmed | `dba11d6` |
| 13 | Low | Title and tags of protected links were visible without the password | Confirmed | `a6f7948` |
| 14 | Low | Limits applied to single IPv6 addresses, so a /64 could avoid them | Review | `fae03d8` |
| 15 | Low | The per-address connection limit applied to NGINX as a whole | Review | `fae03d8` |
| 16 | Low | Idempotency keys were shared by all credentials, so a key could return a link of another client | Review | `a6f7948` |
| 17 | Low | A visitor could choose the country with `X-Country-Code` when Cloudflare sent none | Review | NGINX snippet |
| 18 | Low | Restore was limited to 8 KB, so a normal snapshot could not be restored | Confirmed | `a6f7948` |
| 19 | Low | The shutdown flag was shared between threads without synchronization | Confirmed (ThreadSanitizer) | `src/main.c` |

Functional defects found on the way and fixed: administrators could not clear `mobile_url`;
text outside ASCII was removed from titles; bulk creation skipped invalid items without an
error; uptime was wrong; social cards were SVG, which networks do not show.

## Security of the new features

| Feature | Main risk | Control |
| --- | --- | --- |
| Public creation | Mass abuse | Off by default. Signed single-use challenge, limits per client and per site, one-year maximum, no routing or tags. Reported links warn first and close after three reports |
| Management links | Token theft | 32 random characters, only the hash is stored, sent after `#` and in a header. An owner cannot enable a link that an operator disabled |
| Secret notes | Server compromise, previews | Encrypted in the browser. Reading needs a `POST`, so opening the page does not use up the note |
| Reports | Flooding | One open report per client and link, rate limited |
| Templates | XSS | Values are escaped by default, unknown names fail the page, and the CSP allows no inline script |
| Uploaded QR text | Resource use | 600 bytes, rate limited, not stored |

## Verification

| Check | Result |
| --- | --- |
| Tests with GCC 15 and Clang | Pass |
| Tests under AddressSanitizer and UBSan | Pass |
| ThreadSanitizer, 8 parallel clients | One race, finding 19, fixed |
| Click limit of 50 under 480 parallel requests | Exactly 50 redirects |
| `/health` during 12 parallel password attempts | 1 ms, from 5.24 s. Excess attempts receive `503` |
| `cppcheck` exhaustive | No findings |
| NGINX template in a private instance | Valid. Caching, body limits and header stripping confirmed |
| Upgrade and rollback on a version 2 database | Pass |
| QR codes read by an independent decoder | 162 of 162, three shapes at three sizes |
| Browser flows on phone, tablet and desktop, light and dark | Pass, no console or CSP errors |

## Limitations and remaining risk

- During the audit, production data, secrets and private NGINX files were not read.
- Rate limits live in memory. A restart clears them, and they are not shared between instances.
- Two password checks run at the same time. An attacker with many addresses can still make
  other visitors of protected links wait or receive `503`; the rest of the site is not affected.
- A protected link accepts 600 password attempts an hour in total. This stops distributed
  guessing, but also lets an attacker with over a hundred addresses block that link for a while.
- Destinations are compared with a phishing list that is up to six hours old. New phishing
  sites are missed until they are listed, so public creation still depends on reports.
- Cloudflare adds an inline script to pages. The vhost allows it with a per-request nonce, so
  no other inline script runs.

## Follow-up on the same day

- The parsers were fuzzed with libFuzzer under AddressSanitizer and UBSan (`make fuzz`, also in
  CI). One defect was found and fixed: the PNG encoder indexed a row with a wrapped unsigned
  offset. The result was correct on this platform and no memory outside the image was read, but
  the C standard does not define it.
- Destinations are checked against a phishing list when a link is created, edited or opened.

## Deployment status

The fixes were deployed to production on 2026-12-24, together with the merged NGINX vhost.
Existing links, headers, body limits, edge caching of administrator exports and the browser
interface were verified on the public address. This step read the installed NGINX files and
row counts of the production database.
