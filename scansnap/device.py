"""Device access: one interface, a file-backed implementation, the wire client.

`Device.read()` returns the whole state (the envelope of PROTOCOL.md:
conn_user, profiles, version); `Device.write(state)` replaces it on the
scanner, so callers always pass the complete state. FileDevice backs dry runs
against a backup and the tests; NetworkDevice talks to the scanner over the
control channel (wire.py).
"""

import copy
import json
import os

from . import wire


class DeviceError(Exception):
    pass


class Device:
    notes = ()

    def read(self):
        raise NotImplementedError

    def write(self, state):
        raise NotImplementedError


class FileDevice(Device):
    def __init__(self, path):
        self.path = path

    def read(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                state = json.load(f)
        except (OSError, ValueError) as e:
            raise DeviceError(f"cannot read {self.path}: {e}") from e
        return check_state(state)

    def write(self, state):
        check_state(state)
        tmp = f"{self.path}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp, self.path)


class NetworkDevice(Device):
    """The scanner over TCP 53219.

    read() needs no registration. write() needs the client's WireIdentity: it
    re-reads first and refuses if the state changed since read() (someone else
    wrote in between), writes inside the pairing window, always leaves it, and
    reads back to check that the selected host's and its own profiles are
    what was sent.
    """

    def __init__(self, address, identity=None, timeout=10.0):
        host, port = wire.split_address(address)
        self.identity = identity
        self.control = wire.Control(host, identity or wire.WireIdentity(""), port, timeout)
        self._seen = None
        self.notes = []

    def _get(self):
        try:
            return check_state(self.control.get())
        except wire.ProtocolError as e:
            raise DeviceError(str(e)) from e

    def device_name(self):
        try:
            return self.control.device_name()
        except wire.ProtocolError as e:
            raise DeviceError(str(e)) from e

    def read(self):
        state = self._get()
        self._seen = copy.deepcopy(state)
        return state

    def write(self, state):
        check_state(state)
        if not self.identity or not self.identity.host_id:
            raise DeviceError("writing to a scanner needs the client identity (--host-id, --user-id)")
        current = self._get()
        if self._seen is not None and current != self._seen:
            raise DeviceError("the scanner state changed since it was read; run again")
        result = {}
        try:
            with self.control.pairing(result):
                self.control.set(state)
                self.control.announce()
        except wire.ProtocolError as e:
            raise DeviceError(f"write failed: {e}") from e
        finally:
            leave = result.get("leave_status")
            if leave == wire.STATUS_NOT_SELECTED:
                self.notes.append("this client is not selected on the scanner panel; pick it "
                                  "there once to use its profiles")
            elif wire.is_error(leave):
                self.notes.append(f"leaving the pairing state answered {wire.status_text(leave)}; "
                                  "if the panel shows Processing, power-cycle the scanner")
        back = self._get()
        self._seen = copy.deepcopy(back)
        sel = (back["conn_user"].get("select") or {}).get("id")
        for host in {sel, self.identity.host_id}:
            if _owned_ids(back, host) != _owned_ids(state, host):
                raise DeviceError(f"read-back differs from what was written for host {host}")


def _owned_ids(state, host_id):
    from .profiles import owner
    return sorted(p.get("prof_id", "") for p in state["profiles"] if owner(p, state) == host_id)


def check_state(state):
    """Validate the envelope of PROTOCOL.md; unknown fields are left alone."""
    cu = state.get("conn_user") if isinstance(state, dict) else None
    if not isinstance(cu, dict) or not isinstance(cu.get("users"), list) \
            or not isinstance(state.get("profiles"), list) \
            or not isinstance(cu.get("select", {}), dict):
        raise DeviceError('state must be {"conn_user": {"select": {...}, "users": [...]}, '
                          '"profiles": [...], "version": n}')
    return state


def open_device(target, identity=None, timeout=10.0):
    """`file:<path>` for a state file, anything else is a scanner address
    (`host`, `host:port`, `[v6]:port`)."""
    if target.startswith("file:"):
        return FileDevice(target[5:])
    return NetworkDevice(target, identity, timeout)
