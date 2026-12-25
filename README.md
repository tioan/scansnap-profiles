# scansnap-profiles

Manage the scan profiles of a Fujitsu/PFU ScanSnap iX1600 over Wi-Fi, without ScanSnap Home.

The scanner can save straight to an SMB share ("save to network folder"), but ScanSnap Home is the only official way to set such a profile up. This tool writes those profiles itself, so they can live in a config file, in version control or in a NixOS configuration, with the passwords coming from a secret store.

- Create, copy and delete network-folder profiles, or reconcile them from a spec file with `apply`.
- Every write is a dry run unless you pass `--commit`.
- `backup` and `restore` of the scanner's whole profile list.
- `status` and `discover`, with optional Prometheus textfile metrics.
- A library layer under the CLI (`scansnap.wire`, `scansnap.device`, `scansnap.profiles`) for use from other code.

Tested on a ScanSnap iX1600, firmware 0V00. Other ScanSnap Wi-Fi models share the control protocol, but whether they offer network-folder profiles has not been checked.

## Install

```
pip install .            # or: nix run github:tioan/scansnap-profiles -- --help
scansnap --help
```

Python 3.11 or newer with `cryptography`.

## Quick start

```
scansnap discover                                  # find scanners on the local segment (UDP 52217)
scansnap --device 192.0.2.5 status                 # registered hosts and their profile counts
scansnap --device 192.0.2.5 list                   # all readable profiles
scansnap --device 192.0.2.5 backup scanner.json    # keep a copy first
```

Describe the profiles you want in a spec file (TOML or JSON):

```toml
host_id = "0123456789abcdef"                  # 16 hex: this client's identity on the scanner, pick once
user_id = "0123456789ABCDEF0123456789ABCDEF"  # 32 hex, pick once
user_name = "scanner-sync"                    # shown on the panel, at most 30 characters

[server]
address = "192.0.2.10"   # the SMB server; an IP is safest (a name must resolve on the scanner)
domain = ""

[scan]                   # optional: scan settings for all profiles
paper_handling = "both"  # "both" sides or "single"
blank_page = false       # true: the scanner drops blank sides
file_format = "pdf"      # "pdf" or "jpeg"
rotate = 4               # page rotation, the scanner's integer (PROTOCOL.md)

[[profile]]
name = "Alice"
folder_path = "/Share/Alice"
user = "alice_scanner"
password_ref = "alice_scanner"   # handed to --password-command

[[profile]]
name = "Bob"
folder_path = "/Share/Bob"
user = "bob_scanner"
password_ref = "bob_scanner"
rotate = 0                       # optional: each [scan] setting can be given per profile and wins
```

Then:

```
scansnap --device 192.0.2.5 --password-command 'cat /run/secrets/{ref}' apply profiles.toml
scansnap --device 192.0.2.5 --password-command 'cat /run/secrets/{ref}' --commit apply profiles.toml
```

The first command prints the plan. The second writes it. After the first write, pick the new host (`user_name`) once on the scanner's panel: tap the host name at the top left. While the scanner takes the profiles it logs in to each share itself and refuses a profile it cannot reach. A second `apply` prints `nothing to change`.

`--password-command` runs without a shell; `{ref}` is replaced by the profile's `password_ref`. Passwords stay in memory and are never printed; the plan names changed fields, not values.

The scan settings are explained in [PROTOCOL.md](PROTOCOL.md); `rotate` is the integer the scanner stores (0, 2 and 4 are verified). Without a setting, a new profile gets `paper_handling` "both", `blank_page` true, `file_format` "pdf" and `rotate` 0, and `apply` leaves the value of an existing profile alone.

Other commands:

```
scansnap --device ... --host-id H --user-id U --user-name N create --name N --server IP --folder F --user U --password-ref R [--paper-handling both|single] [--blank-page|--no-blank-page] [--file-format pdf|jpeg] [--rotate V]
scansnap --device ... --host-id H --user-id U --user-name N copy SRC DST [--folder F] [--server S]
scansnap --device ... --host-id H --user-id U [--allow-foreign] delete NAME
scansnap --device ... --host-id H --user-id U restore scanner.json
scansnap --device file:scanner.json list          # work on a backup copy instead of the scanner
```

`--device` takes `host`, `host:port`, `[v6]:port` or `file:<state.json>`. `--metrics-file` writes Prometheus textfile metrics for `apply` and `status`.

## How writes behave

A write replaces the profile list of every host registered on the scanner, and the read may show only the selected host's profiles. Profiles of other hosts can therefore be lost. ScanSnap Home, if it runs, puts its own list back the next time it connects and removes yours, so use one or the other.

- Each write re-reads first and refuses if the state changed since it was read.
- It writes inside the scanner's pairing window and always leaves that window again, also after an error. Otherwise the panel would stay on "Processing" until a power cycle.
- It reads back and checks the result.
- `delete` and `apply --prune` touch other hosts' profiles (for example ScanSnap Home's built-in defaults) only with `--allow-foreign`.
- If the selected host would own no profile, the plan warns: the panel may hang until a power cycle.

## The credential fields

A network-folder profile carries the SMB user name and password as `base64(AES-256-CBC(PKCS7(text)))` under a fixed key and IV that ScanSnap Home embeds and the firmware knows. They are built into `scansnap/crypto.py` for interoperability with hardware you own; `--key-file`/`--iv-file` or `SCANSNAP_AES_KEY`/`SCANSNAP_AES_IV` (hex) override them.

Anyone on the scanner's network can read these fields, and the scanner's SMB session is signed but not encrypted. Give each profile its own share account that can write only its own folder.

## Network

| Port | Proto | Direction | Purpose |
|---|---|---|---|
| 52217 | UDP | host -> scanner, broadcast | discovery (`discover` only) |
| 53219 | TCP | host -> scanner | control channel: all profile work |
| 445 | TCP | scanner -> SMB server | the scans themselves |

The scanner speaks SMB 3.0.2 only, with signing and without encryption; a Samba server needs `server min protocol = SMB3_02` and must not require encryption for it. Discovery is IPv4 broadcast and needs the same L2 segment; everything else works across a router with the scanner's address.

## Protocol

[PROTOCOL.md](PROTOCOL.md) documents the frames, the commands, the write sequence, the status codes, the profile JSON and the credential encryption. The network-folder profile and its encryption were not documented before.

## Tests

```
python3 -m unittest -v test_scansnap
```

The tests use sanitised fixtures and a fake scanner on loopback (IPv4 and IPv6). `fixtures/README.md` describes the fixtures.

## Credits

- [elte0/scansnack](https://github.com/elte0/scansnack/tree/cf3464f6eed8c9fdb43bb3286b44e10d95c0874b) (MIT) documented the iX1500's Wi-Fi protocol: [the ssNR framing, the control-channel commands, the registration body, the pairing sequence and the discovery format](https://github.com/elte0/scansnack/blob/cf3464f6eed8c9fdb43bb3286b44e10d95c0874b/docs/protocol-ix1500.md). The wire layer here (`scansnap/wire.py`) is written anew after [their client](https://github.com/elte0/scansnack/blob/cf3464f6eed8c9fdb43bb3286b44e10d95c0874b/src/scansnap/adapters/ix1500/control.py), and `fixtures/wire_vectors.json` holds byte vectors from [their anonymised pairing capture](https://github.com/elte0/scansnack/blob/cf3464f6eed8c9fdb43bb3286b44e10d95c0874b/tests/fixtures/captures/01_pairing.json). Their licence: [LICENSE-scansnack](LICENSE-scansnack).
- [appositeit/panelbeater#27](https://github.com/appositeit/panelbeater/issues/27) described how profile writes behave on the iX1600.
- [Nicolapps/scandal](https://github.com/Nicolapps/scandal) showed a working profile write on the iX1600.

Not affiliated with or endorsed by PFU or Fujitsu. ScanSnap is a trademark of PFU Limited.

## Licence

MIT, see [LICENSE](LICENSE).
