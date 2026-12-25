"""Spec file (JSON or TOML) to built profiles.

    host_id = "<16 hex>"          # the client's stable identity
    user_id = "<32 hex>"
    user_name = "scanner-sync"
    host_address = ""             # optional; default: taken from an existing profile
    [server]
    address = "192.0.2.10"        # IP preferred; a hostname leaves ip_address empty
    domain = ""
    [scan]                        # optional: scan settings for all profiles
    paper_handling = "both"       # "both" sides or "single"
    blank_page = false            # true: the scanner drops blank sides
    file_format = "pdf"           # "pdf" or "jpeg"
    rotate = 4                    # page rotation, the device's integer (PROTOCOL.md)
    [[profile]]
    name = "Docs"
    folder_path = "Share/Docs"
    user = "alice"
    password_ref = "alice"        # handed to the password command, never stored
    rotate = 0                    # optional: each [scan] setting, and wins over it

Without a setting, a new profile gets the defaults (both sides, blank sides dropped,
PDF, no rotation) and apply leaves the value of an existing profile alone.
"""

import json
import subprocess
import shlex
import tomllib

from . import profiles


class SpecError(Exception):
    pass


# Scan settings of [scan] and of a profile: key -> (what is allowed, the device's
# scan_info value for a spec value, or None if that is not allowed). The keys are
# the device's field names. type(), not isinstance(): a bool is not a rotation.
_SCAN_SETTINGS = {
    "paper_handling": ('"both" or "single"',
                       lambda v: v if v in profiles.PAPER_HANDLING else None),
    "blank_page": ("true or false", lambda v: v if type(v) is bool else None),
    "file_format": ('"pdf" or "jpeg"',
                    lambda v: profiles.FILE_FORMATS.get(v) if type(v) is str else None),
    "rotate": ("a non-negative integer", lambda v: v if type(v) is int and v >= 0 else None),
}


def load(path):
    try:
        with open(path, "rb") as f:
            raw = f.read()
        data = json.loads(raw) if path.endswith(".json") else tomllib.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as e:
        raise SpecError(f"cannot read spec {path}: {e}") from e
    for k in ("host_id", "user_id", "user_name", "server", "profile"):
        if k not in data:
            raise SpecError(f"spec lacks {k!r}")
    if "address" not in data["server"]:
        raise SpecError("spec lacks server.address")
    scan = data.get("scan", {})
    if not isinstance(scan, dict):
        raise SpecError("spec 'scan' must be a table")
    _check_scan(scan, "scan")
    for p in data["profile"]:
        for k in ("name", "folder_path", "user", "password_ref"):
            if not p.get(k):
                raise SpecError(f"profile {p.get('name', '?')!r} lacks {k!r}")
        _check_scan(p, f"profile {p['name']!r}")
    return data


def _check_scan(table, where):
    for key, (allowed, device_value) in _SCAN_SETTINGS.items():
        if key in table and device_value(table[key]) is None:
            raise SpecError(f"{where}: {key} must be {allowed}")


def scan_settings(spec):
    """{profile name: {scan_info field: device value}} for what the spec sets."""
    default = spec.get("scan", {})
    out = {}
    for p in spec["profile"]:
        merged = {**default, **p}
        settings = {key: device_value(merged[key])
                    for key, (_, device_value) in _SCAN_SETTINGS.items() if key in merged}
        if settings:
            out[p["name"]] = settings
    return out


def fetch_password(command, ref):
    """Run `command` (no shell; {ref} replaced) and return stdout, in memory only."""
    argv = [a.replace("{ref}", ref) for a in shlex.split(command)]
    try:
        res = subprocess.run(argv, capture_output=True, check=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        # Never echo stderr: it may carry the secret path or value.
        raise SpecError(f"password command failed for ref {ref!r}: {type(e).__name__}") from e
    pw = res.stdout.decode("utf-8").rstrip("\r\n")
    if not pw:
        raise SpecError(f"password command returned nothing for ref {ref!r}")
    return pw


def identity(data):
    try:
        return profiles.Identity(data["host_id"], data["user_id"], data["user_name"],
                                 data.get("host_address", ""))
    except profiles.ProfileError as e:
        raise SpecError(str(e)) from e


def build(spec, key, iv, password_command):
    srv = spec["server"]
    ident = identity(spec)
    scan = scan_settings(spec)
    out = []
    for p in spec["profile"]:
        out.append(profiles.build_network_folder(
            p["name"], ident, srv["address"], p["folder_path"], p["user"],
            fetch_password(password_command, p["password_ref"]), key, iv,
            domain=srv.get("domain", ""), scan=scan.get(p["name"])))
    return out
