"""Profile model and reconcile logic, independent of the wire protocol.

The device state follows PROTOCOL.md (fixtures/state_get.json is authoritative):

    {"conn_user": {"select": {"id": "<host_id>", "kind": 1}, "users": [...]},
     "profiles": [...], "version": <int>}

Profiles are kept as opaque dicts so every field this code does not know
survives a round trip. A profile's name is `prof_name`. A network-folder
profile (prof_type 3) is owned by `network_folder_info.host_id`, which equals a
`conn_user.users[].host_id`. Other profiles carry no host_id; their owner is
the single registered user whose `name` equals the profile's `user_name`.

A write replaces the whole list for all hosts, so every plan_* function returns
the complete new state with other hosts' profiles unchanged. Profiles of another
host are only touched with allow_foreign=True.
"""

import copy
import ipaddress
import re
import secrets
from dataclasses import dataclass, field

from . import crypto

PROF_TYPE_HOME = 0  # scan to host, managed by ScanSnap Home
PROF_TYPE_CLOUD = 1  # ScanSnap Cloud
PROF_TYPE_NETWORK_FOLDER = 3
NAME_KEY = "prof_name"
NF_KEY = "network_folder_info"
# network_folder_info fields the scanner reports back differently from what it
# was sent (iX1600 fw 0V00: ip_address comes back empty, isRequestAuth as 0,
# and the profile still logs in). They are sent, but not compared.
NF_NORMALIZED = ("ip_address", "isRequestAuth")
# scan_info values (PROTOCOL.md).
PAPER_HANDLING = ("both", "single")
FILE_FORMATS = {"jpeg": 1, "pdf": 2}  # name -> file_format

_HOST_ID = re.compile(r"^[0-9a-fA-F]{16}$")
_USER_ID = re.compile(r"^[0-9a-fA-F]{32}$")


class ProfileError(Exception):
    pass


@dataclass(frozen=True)
class Identity:
    """The client's stable identity: what its registration and profiles carry."""

    host_id: str  # 16 hex
    user_id: str  # 32 hex
    user_name: str
    host_address: str = ""  # optional; else taken from an existing profile

    def __post_init__(self):
        if not _HOST_ID.match(self.host_id or ""):
            raise ProfileError("host_id must be 16 hex characters")
        if not _USER_ID.match(self.user_id or ""):
            raise ProfileError("user_id must be 32 hex characters")
        if not self.user_name:
            raise ProfileError("user_name must not be empty")
        if len(self.user_name) > 30:
            # The scanner rejects a longer user name in 0x0110 (PROTOCOL.md).
            raise ProfileError("user_name must be at most 30 characters")


# ---- state accessors ------------------------------------------------------


def users(state):
    return state["conn_user"]["users"]


def selected(state):
    return (state["conn_user"].get("select") or {}).get("id")


def owner(profile, state=None):
    nf = profile.get(NF_KEY) or {}
    if nf.get("host_id"):
        return nf["host_id"]
    if state is not None:
        ids = [u.get("host_id") for u in users(state) if u.get("name") == profile.get("user_name")]
        if len(ids) == 1:
            return ids[0]
    return None


def find(profiles, name):
    return [p for p in profiles if p.get(NAME_KEY) == name]


# ---- building -------------------------------------------------------------


def new_prof_id():
    return secrets.token_hex(16).upper()


def _scan_info(settings):
    info = {
        "blank_page": True,
        "color_mode": "auto",
        "color_mode_select": ["auto", "color", "gray", "monochrome"],
        "compress": 3,
        "doc_type": "document",
        "file_format": 2,
        "file_format_select": ["jpeg", "pdf"],
        "file_name_rule": {"date_format": 16, "kind": 1, "prefix": "no_title"},
        "long_page": True,
        "paper_handling": "both",
        "paper_handling_select": ["both", "single"],
        "paper_size": 0,
        "reduce_bleed_through": 2,
        "resolution": "auto",
        "resolution_select": ["auto", "normal", "fine", "superfine"],
        "rotate": 0,
        "scan_mode": 1,
        "service_name": "",
    }
    info.update(settings or {})
    return [info]


def build_network_folder(name, identity, server, folder_path, user, password,
                         key, iv, domain="", request_auth=True, scan=None):
    """A complete network-folder profile with the fixture's full field set.

    `server` is an IP (both fields) or a hostname (ip_address stays empty).
    `scan` sets scan_info fields to device values, e.g. {"rotate": 4} (PROTOCOL.md).
    disp_order and an empty host_address are filled in when the plan places it.
    """
    try:
        ipaddress.ip_address(server)
        host, ip = server, server
    except ValueError:
        host, ip = server, ""
    return {
        "classification_type": 1,
        "color_id": 1,
        "disp_order": 0,
        "feed": "normal",
        "feed_select": ["normal", "continuous", "manual"],
        "host_address": identity.host_address,
        "icon_id": 7,
        "isScanSnapCloud": False,
        NF_KEY: {
            "server_host": host,
            "ip_address": ip,
            "folder_path": folder_path,
            "domain": domain,
            # An integer on the wire; the scanner rejects true (0xffffffff).
            "isRequestAuth": int(bool(request_auth)),
            "host_id": identity.host_id,
            "user": crypto.encrypt_field(user, key, iv),
            "password": crypto.encrypt_field(password, key, iv),
        },
        "operate_limit": 0,
        "prof_desc": "Scan, review and edit images before saving to a ",
        "prof_id": new_prof_id(),
        NAME_KEY: name,
        "prof_revision": 1,
        "prof_type": PROF_TYPE_NETWORK_FOLDER,
        "scan_info": _scan_info(scan),
        "scan_limit": 0,
        "sdk_prof": 0,
        "use_default": True,
        "user_id": identity.user_id,
        "user_name": identity.user_name,
    }


# ---- plans ----------------------------------------------------------------


@dataclass
class Change:
    action: str  # register | create | update | delete | keep
    name: str
    detail: str = ""


@dataclass
class Plan:
    state: dict
    changes: list = field(default_factory=list)
    warnings: list = field(default_factory=list)

    @property
    def profiles(self):
        return self.state["profiles"]

    @property
    def dirty(self):
        return any(c.action in ("register", "create", "update", "delete") for c in self.changes)


def _place(state, profile):
    """Give a new profile the next display slot and a host address."""
    profs = state["profiles"]
    profile["disp_order"] = max([p.get("disp_order", 0) for p in profs] + [0]) + 1
    if not profile.get("host_address"):
        profile["host_address"] = next((p["host_address"] for p in profs if p.get("host_address")), "")
    profs.append(profile)


def _register(state, identity, changes):
    if any(u.get("host_id") == identity.host_id for u in users(state)):
        return
    users(state).append({
        "app_ver": 1,
        "color_id": 1,
        "host_id": identity.host_id,
        "icon_id": 1,
        "name": identity.user_name,
        "prof_stat": 1,
        "scloud_user": "",
    })
    changes.append(Change("register", identity.user_name, f"host_id {identity.host_id}"))


def _finish(state, changes):
    warnings = []
    sel = selected(state)
    if sel and not any(owner(p, state) == sel for p in state["profiles"]):
        warnings.append(f"the selected host {sel} would own no profile; the panel may hang "
                        "until a power cycle (PROTOCOL.md)")
    return Plan(state, changes, warnings)


def plan_apply(state, desired, identity, prune=False, allow_foreign=False, scan=None):
    """Reconcile this client's profiles to `desired` (a list of built profiles).

    An existing profile of ours keeps its other fields (prof_id, disp_order, ...);
    only network_folder_info is brought to the spec, and the scan_info fields named
    in `scan` ({name: {field: device value}}); all other settings stay the device's.
    With prune, our profiles that are not in the spec are removed; with
    allow_foreign as well, so are other hosts' profiles that are not in the spec.
    """
    scan = scan or {}
    new = copy.deepcopy(state)
    want = {p[NAME_KEY]: p for p in desired}
    if len(want) != len(desired):
        raise ProfileError("duplicate profile names in the spec")
    for n in want:
        for p in find(new["profiles"], n):
            if owner(p, new) != identity.host_id:
                raise ProfileError(f"profile {n!r} belongs to another host; refusing to touch it")
    out, changes, seen = [], [], set()
    for p in new["profiles"]:
        n = p.get(NAME_KEY)
        own = owner(p, new) == identity.host_id
        if own and n in want and n not in seen:
            seen.add(n)
            merged = copy.deepcopy(p)
            merged[NF_KEY] = want[n][NF_KEY]
            for info in merged.get("scan_info") or []:
                info.update(scan.get(n, {}))
            if not _nf_differs(p, merged):
                changes.append(Change("keep", n))
            else:
                changes.append(Change("update", n, _diff(p, merged)))
            out.append(merged)
        elif prune and (own or allow_foreign) and n not in want:
            changes.append(Change("delete", n, "" if own else f"foreign host {owner(p, new)}"))
        else:
            out.append(p)
    new["profiles"] = out
    created = [n for n in want if n not in seen]
    if created:
        _register(new, identity, changes)
    for n in created:
        _place(new, copy.deepcopy(want[n]))
        changes.append(Change("create", n))
    return _finish(new, changes)


def plan_delete(state, name, host_id, allow_foreign=False):
    hits = find(state["profiles"], name)
    if not hits:
        raise ProfileError(f"no profile named {name!r}")
    foreign = [p for p in hits if owner(p, state) != host_id]
    if foreign and not allow_foreign:
        raise ProfileError(f"profile {name!r} belongs to another host; "
                           "refusing to delete it (needs --allow-foreign)")
    new = copy.deepcopy(state)
    new["profiles"] = [p for p in new["profiles"] if p.get(NAME_KEY) != name]
    detail = f"foreign host {owner(foreign[0], state)}" if foreign else ""
    return _finish(new, [Change("delete", name, detail)])


def plan_copy(state, src, dst, identity, **overrides):
    """Duplicate `src` as `dst` under this client; overrides replace network_folder_info fields."""
    hits = find(state["profiles"], src)
    if len(hits) != 1:
        raise ProfileError(f"expected exactly one profile named {src!r}, found {len(hits)}")
    if find(state["profiles"], dst):
        raise ProfileError(f"profile {dst!r} already exists")
    if hits[0].get("prof_type") != PROF_TYPE_NETWORK_FOLDER:
        raise ProfileError(f"profile {src!r} is not a network-folder profile")
    new = copy.deepcopy(state)
    prof = copy.deepcopy(hits[0])
    prof.update({NAME_KEY: dst, "prof_id": new_prof_id(), "user_id": identity.user_id,
                 "user_name": identity.user_name})
    prof[NF_KEY]["host_id"] = identity.host_id
    prof[NF_KEY].update({k: v for k, v in overrides.items() if v is not None})
    changes = []
    _register(new, identity, changes)
    _place(new, prof)
    changes.append(Change("create", dst, f"copy of {src}"))
    return _finish(new, changes)


def plan_create(state, profile, identity):
    n = profile[NAME_KEY]
    if find(state["profiles"], n):
        raise ProfileError(f"profile {n!r} already exists; use apply to update")
    new = copy.deepcopy(state)
    changes = []
    _register(new, identity, changes)
    _place(new, copy.deepcopy(profile))
    changes.append(Change("create", n))
    return _finish(new, changes)


def _changed_nf_keys(old, new):
    a, b = old.get(NF_KEY) or {}, new.get(NF_KEY) or {}
    return sorted(k for k in set(a) | set(b) if k not in NF_NORMALIZED and a.get(k) != b.get(k))


def _nf_differs(old, new):
    rest = lambda p: {k: v for k, v in p.items() if k != NF_KEY}  # noqa: E731
    return rest(old) != rest(new) or bool(_changed_nf_keys(old, new))


def _changed_scan_keys(old, new):
    pairs = zip(old.get("scan_info") or [], new.get("scan_info") or [])
    return sorted({k for a, b in pairs for k in set(a) | set(b) if a.get(k) != b.get(k)})


def _diff(old, new):
    """Names of the changed fields, never their values."""
    keys = _changed_nf_keys(old, new) + _changed_scan_keys(old, new)
    return "changed: " + ", ".join(keys or ["other fields"])
