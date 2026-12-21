# Fixtures for the ScanSnap iX1600 profile tool

Sanitised test data derived from live captures. No real passwords, folder paths, IPs,
device ids, names or ScanSnap Cloud tokens: all identifiers are dummies
(`1111...`/`2222...` host ids, `AAAA...`/`BBBB...` user ids, TEST-NET addresses).

- **state_get.json** — a full get-reply envelope: `conn_user` (two registered hosts,
  `host-primary` = active, `host-secondary` = foreign) plus seven profiles. Five built-in
  `prof_type` 0 defaults (incl. Receipts) and one `prof_type` 3 network folder owned by
  `host-primary`, and one `prof_type` 3 "Foreign Folder" owned by `host-secondary` (for
  the foreign-profile-preservation test). Field sets match the real wire format exactly.
- **crypto_vectors.json** — AES-256-CBC/PKCS7 test vectors under a **throwaway** key/IV
  (documented in the file), NOT the real ScanSnap Home key. For a deterministic crypto
  unit test. The ScanSnap Home key is built into `scansnap/crypto.py`.
- **wire_vectors.json** — byte vectors for the wire client: the 0x11 register body (flag 5 and 0),
  0x0100/0x0210 requests, get reply, set/announce acknowledgements, 0x13 reply and a discovery
  reply, from the anonymised pairing capture of elte0/scansnack (MIT, commit cf3464f6); the
  greeting is from an iX1600.
- **ssnr_decode.py** — reference extractor: ssNR control-channel frames + embedded JSON
  from a classic pcap. Used to produce these fixtures; a reference for the wire framing.

See ../PROTOCOL.md for the protocol.
