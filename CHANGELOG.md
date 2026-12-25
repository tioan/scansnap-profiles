# Changelog

## v0.1.0 – unreleased

First release.

- Network-folder profiles: create, copy, delete, `apply` from a spec file (dry run unless `--commit`), backup and restore.
- Wire client: control channel (TCP 53219) with the pairing sequence, discovery (UDP 52217), IPv4 and IPv6 addresses.
- Page rotation: `[scan] rotate` and a per-profile `rotate` in the spec, `create --rotate`.
- `status` with Prometheus textfile metrics.
- Tested live on a ScanSnap iX1600, firmware 0V00.
