# Roadmap

Ideas that are not implemented. What exists is described in the [README](../README.md).

- **Reputation checks for new links.** The service has no outbound network access by design. A
  local copy of a phishing domain list, refreshed by a separate timer, would fit that model.
- **Dead destination alerts.** Needs the same separate process, for the same reason.
- **Accounts.** Management links cover single links. Accounts would only be justified by teams.
- **Translations.** Texts live in `web/pages` and `web/js`, in English only.
- **Browser tests in CI.** Page flows are checked by hand with a headless browser; CI covers the
  C code, the HTTP interface and the proof-of-work script.
