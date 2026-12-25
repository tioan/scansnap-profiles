"""Spec file (JSON or TOML) to built profiles.

    host_id = "<16 hex>"          # the client's stable identity
    user_id = "<32 hex>"
    user_name = "scanner-sync"
    host_address = ""             # optional; default: taken from an existing profile
    [server]
    address = "192.0.2.10"        # IP preferred; a hostname leaves ip_address empty
    domain = ""
    [scan]                        # optional: scan settings for all profiles
    rotate = 4                    # page rotation, the device's integer (PROTOCOL.md)
    [[profile]]
    name = "Docs"
    folder_path = "Share/Docs"
    user = "alice"
    password_ref = "alice"        # handed to the password command, never stored
    rotate = 0                    # optional: wins over [scan]

Without `rotate`, a new profile gets 0 and apply leaves an existing value alone.
"""

import json
import subprocess
import shlex
import tomllib

from . import profiles


class SpecError(Exception):
    pass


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
    _check_rotate(scan, "scan")
    for p in data["profile"]:
        for k in ("name", "folder_path", "user", "password_ref"):
            if not p.get(k):
                raise SpecError(f"profile {p.get('name', '?')!r} lacks {k!r}")
        _check_rotate(p, f"profile {p['name']!r}")
    return data


def _check_rotate(table, where):
    # type(), not isinstance(): a bool is not a rotation.
    if "rotate" in table and (type(table["rotate"]) is not int or table["rotate"] < 0):
        raise SpecError(f"{where}: rotate must be a non-negative integer")


def rotations(spec):
    """{profile name: rotate} for the profiles the spec sets a rotation for."""
    default = spec.get("scan", {})
    return {p["name"]: {**default, **p}["rotate"] for p in spec["profile"]
            if "rotate" in default or "rotate" in p}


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
    rotate = rotations(spec)
    out = []
    for p in spec["profile"]:
        out.append(profiles.build_network_folder(
            p["name"], ident, srv["address"], p["folder_path"], p["user"],
            fetch_password(password_command, p["password_ref"]), key, iv,
            domain=srv.get("domain", ""), rotate=rotate.get(p["name"], 0)))
    return out
