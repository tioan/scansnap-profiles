# ScanSnap iX1600 Wi-Fi protocol (reverse-engineered)

Reverse-engineered on an iX1600 (firmware 0V00) by capturing ScanSnap Home traffic.
Credit prior art for the control protocol: elte0/scansnack (MIT), Nicolapps/scandal,
appositeit/panelbeater (GPL-2.0). The network-folder profile and its credential
encryption are documented here for the first time.

## Transport

| Port | Proto | Purpose |
|------|-------|---------|
| 52217 | UDP (broadcast) | discovery / heartbeat — host and scanner must share one L2 segment |
| 53218 | TCP | scan data channel (SCSI-like), not needed to manage profiles |
| 53219 | TCP | control channel: registration, users and profiles (JSON) |
| 53220 / 55265 | UDP | notifications from scanner to host |

## Frame

All integers big-endian unless marked LE. One TCP connection per command on 53219:
connect, read the scanner's 16-byte greeting, send one frame, read one reply.

Host -> scanner, 32-byte header + body:

| Offset | Content |
|---|---|
| 0 | u32 length of the whole frame (header included) |
| 4 | `"ssNR"` |
| 8 | u32 command |
| 12 | u32 0 |
| 16 | 6 B host MAC (any stable value; the CLI derives a locally administered one from `host_id`) |
| 22 | u16 0 |
| 24 | 4 B extra (`0x12`: u32 1; otherwise 0) |
| 28 | u32 0 |

Scanner -> host, 16-byte header + body: u32 length, `"ssNR"`, u32 0, u32 status. The
greeting is that header alone, status 0 (iX1600 fw 0V00: `00000010 73734e52 00000000 00000000`).

| Command | Meaning | Body / reply |
|---|---|---|
| `0x11` | register: flag 5 = enter pairing, 0 = connect / leave pairing | 352-byte body (below); status at offset 12 |
| `0x12` | unknown, sent as ScanSnap Home does | no body, extra = 1; sometimes no reply |
| `0x13` | device name | reply body: 64 B NUL-terminated name (`iX1600-<serial>`) |
| `0x30` | state | reply u32 at offset 16, meaning unknown |
| `0x41` | JSON call | body below |

`0x11` body (352 bytes, rest 0): offset 0 `01 00 1e 00`; 4 u32 flag; 12 host IPv4 (0 when the
host talks IPv6); 18 u16 host UDP port (55265); 68 u16 year, u8 month, day, hour, minute,
second, 0 (local time); 76 8 B host_id; 84 i32 time-zone bias in seconds (minus UTC offset).

`0x41` body: u32 length of the rest, u16 sub-command, 10 B 0, u32 **LE** JSON length, JSON
(ScanSnap Home: indent 2, separator `" : "`). The reply carries the same layout from offset 16
(reply sub-command at 20, LE JSON length at 32, JSON at 36). A reply without JSON is an
acknowledgement with u32 status at offset 24, 0 = ok. A shorter reply is an error frame with
the status at offset 12.

Status values seen: `fffffffe` wrong state (for example `0x0110` outside pairing),
`fffffffc` still pairing (`0x11` flag 0 without the `0x30`/`0x12` before it),
`fffffff9` this host is not selected on the panel (`0x11` flag 0; expected until the user
picks the host once), `ffffffff` write rejected (reordered user list, changed `select`, user
name over 30 characters, or a malformed profile such as `isRequestAuth: true`), and
`0101xxxx` / `0106xxxx` the share check failed (the scanner logs in to the network folder
itself while it takes `0x0110`; `01010000` seen for a wrong password).

Credit: framing, commands and pairing sequence are documented by elte0/scansnack (MIT) for
the iX1500 and hold unchanged on the iX1600.

## Commands (control channel)

`0x41` sub-commands:
- `0x0100` get: replies with the state (see Envelope). Works without registration.
- `0x0110` set: writes the state. Accepted only while pairing (see the write sequence).
- `0x0210` announce: `{"host_address", "function_level": 2, "current_user_id", "host_port", "version": 1}`.
- `0x0610` select the active profile (`{"version": 1, "prof_id"}`), not used here.

Write sequence, each step its own connection:
`0x13 -> 0x0100 -> 0x30 -> 0x12 -> 0x11 (flag 5) -> 0x0110 -> 0x0210 -> 0x30 -> 0x12 -> 0x11 (flag 0)`.
The last three always run, also after an error, or the panel stays on "Processing" until a
power cycle. The final `0x11` answers `fffffff9` until the host is selected on the panel.

A write replaces the profile list of **all** hosts, and the read may not show them all.
appositeit/panelbeater#27 reports that on an iX1600 `0x0100` returns only the selected host's
profiles. Seen here (fw 0V00): with host A selected, a read showed host B's freshly written
profiles; after B was then selected on the panel and B wrote again, A's only profile was gone,
so either the read hid it or the panel switch removed it. Treat every write as replacing what
the read returned. The client re-reads right before writing and checks the read-back. If the selected host owns no profile the panel hangs until
a power cycle. A new host is picked once on the panel (tap the host name at the top left).

Fields the scanner reports back differently from what it was sent, while the profile still
works: `network_folder_info.ip_address` comes back empty and `isRequestAuth` as 0. An update
with the same `prof_revision` is accepted; no bump is needed.

## Envelope (get reply / set payload)

```json
{
  "conn_user": {
    "select": { "id": "<host_id 16-hex>", "kind": 1 },
    "users": [ { "app_ver", "color_id", "host_id", "icon_id", "name",
                 "prof_stat", "scloud_user" }, ... ]
  },
  "profiles": [ <profile>, ... ],
  "version": <int>
}
```

- `conn_user.users[]` is the list of registered hosts; each has a 16-hex `host_id`.
- `conn_user.select.id` is the active host's `host_id`.
- There is no top-level `users` key; the users live under `conn_user`.

## Profile

A profile is an opaque dict; preserve every field on a round trip. Top-level keys seen:
`prof_name`, `prof_type`, `prof_id`, `prof_revision`, `prof_desc`, `user_id`,
`user_name`, `host_address`, `disp_order`, `icon_id`, `color_id`, `classification_type`,
`operate_limit`, `scan_limit`, `sdk_prof`, `use_default`, `isScanSnapCloud`, `feed`,
`feed_select`, `scan_info`, and, for `prof_type` 3, `network_folder_info`.

- **Name key is `prof_name`** (not `name`).
- `prof_type`: 0 = scan to host (ScanSnap Home manages it), 1 = ScanSnap Cloud,
  **3 = save to network folder**.
- **Ownership:** for a network-folder profile the owning host is
  `network_folder_info.host_id` (16-hex), which equals a `conn_user.users[].host_id`
  and matches `conn_user.select.id`. (Each profile also carries a 32-hex `user_id`
  and a `user_name`; the 16-hex `host_id` is the host link used for "don't touch other
  hosts' profiles".)
- `classification_type` marks ScanSnap Home document-type profiles: 2 = business cards,
  3 = receipts — these built-in defaults are undeletable in the ScanSnap Home GUI, but
  on the scanner they are ordinary JSON entries.
- A freshly created profile must carry the full top-level field set (see the fixture),
  not only name/type/network_folder_info, or the scanner rejects it.

### scan_info[]

The scan settings of a profile. `apply` can set these fields; the others are kept as they are.

| Field | Values | Effect |
|---|---|---|
| `paper_handling` | `"both"`, `"single"` (as in `paper_handling_select`) | both sides of a sheet, or one |
| `blank_page` | `true`, `false` | `true`: the scanner drops blank sides |
| `file_format` | 1 = JPEG, 2 = PDF (`file_format_select` names both) | the files written to the folder |
| `rotate` | an integer, below | page rotation |

Verified on the iX1600 (fw 0V00):

- `file_format` 1 with `paper_handling` "single" writes one .jpg per sheet (three sheets gave
  three files at 300 dpi). `file_format` 1 with "both" is not tested.
- `file_format` 2 writes one PDF per batch.
- `paper_handling` "both" with `blank_page` false gives exactly two pages per sheet (three
  sheets gave a 6-page PDF), blank backs included. With `blank_page` true the scanner drops
  blank sides.
- ScanSnap Home's help hides "PDF page split" for network-folder profiles: the scanner cannot
  start a new PDF per sheet.

### scan_info[].rotate

Page rotation, an integer. ScanSnap Home's binary lists its option names in the order of the
middle column; the values verified on the scanner fit that order as an index. For the other
values the index is only a hypothesis.

| Value | Option name (order in the binary) | Seen on the iX1600 (fw 0V00) |
|---|---|---|
| 0 | OFF | verified: no rotation |
| 1 | Auto | not tested |
| 2 | Duplex CW90 RL | verified: front 90° clockwise, back 90° counter-clockwise ("Rotate 90° CW (vertical bound)") |
| 3 | Duplex CW90 UD | not tested |
| 4 | Duplex CW180 RL | verified: both sides 180° ("Rotate 180° (vertical bound)") |
| 5 | Duplex CW180 UD | not tested |
| 6 | Duplex CCW90 RL | not tested |
| 7 | Duplex CCW90 UD | not tested |
| 8 | CW90 | not tested |
| 9 | CW180 | not tested |
| 10 | CCW90 | not tested |

Measured with `paper_handling: both`, one double-sided sheet per value, loaded printed side to
the back and top edge up: the orientation came from OCRmyPDF's "page is facing" messages and
was checked by eye. Loaded that way, both sides arrive upside down with 0 and upright with 4;
4 also turns the front correctly with `paper_handling` "single".
PFU's help offers automatic rotation only for profiles managed on a computer, not for network
folders.

### network_folder_info (prof_type 3)

```json
{
  "server_host": "<ip or hostname>",
  "ip_address":  "<ip, empty if server_host is a hostname>",
  "folder_path": "/share/sub",
  "domain":      "",
  "isRequestAuth": 1,
  "host_id":     "<owning host, 16-hex>",
  "user":        "<base64(enc(username))>",
  "password":    "<base64(enc(password))>"
}
```

Prefer an IP in both `server_host` and `ip_address`; a hostname goes in `server_host`
with `ip_address` empty (it must be resolvable by the scanner). The scanner offers only
SMB 3.0.2, signing optional, no encryption.

## Credential encryption

`user` and `password` are `base64( AES-256-CBC( PKCS7( utf-8 text ) ) )` with a **fixed
key and IV embedded in ScanSnap Home** (identical across installs, known to the firmware).
The cipher is deterministic, so equal input gives equal output — that is how `apply`
tells "unchanged" from "changed".

- key (32 ASCII characters): `bU6XU0idLaIUascD74CS25i1qZfmJENj`
- IV (16 ASCII characters): `X3t1j8XTG08KDhW8`

They are literals in ScanSnap Home's shared frameworks and were confirmed by reproducing
captured profile fields byte for byte. `scansnap/crypto.py` uses them by default;
`--key-file`/`--iv-file` or `SCANSNAP_AES_KEY`/`SCANSNAP_AES_IV` (hex) override them.
`fixtures/crypto_vectors.json` adds vectors under a throwaway key.
