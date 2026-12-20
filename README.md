# omabubbles-nac (public core and reference)

SSPL-1.0 packages for omabubbles device activation:

- `core/` — package `omabubbles-nac-core` 0.2.2: shared contract, setup engine,
  policy, hardware-code parser and staging/commit logic.
- `reference/` — package `omabubbles-nac` 0.3.2: simulated backend for UI and
  daemon development. It never touches the network or a real account directory.

The real (live) backend is private and is swapped in locally by a Cargo
`[patch]` at the same package name and version. This repository contains no
Apple credentials, keys, captured payloads or endpoint code.

The reference backend requires a sandbox data directory carrying the marker
file `.omabubbles-reference-sandbox`. Its scenario is selected with
`OMABUBBLES_REFERENCE_SCENARIO` (`happy`, `sms`, `bad_credentials`, `bad_code`,
`network`, `circle_required`, `extra_step`, `sms_unavailable`,
`registration_refused`, `internal`, `slow`).

```sh
cargo test
```
