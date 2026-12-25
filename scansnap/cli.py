"""Command line. Every write is a dry run unless --commit is given."""

import argparse
import json
import os
import sys
import time

from . import crypto, device, profiles, spec, wire


def _rotation(text):
    if not text.isdecimal():
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return int(text)


def _parser():
    # No abbreviations: Python 3.11 reads "create --user" as an abbreviation of
    # --user-id/--user-name.
    p = argparse.ArgumentParser(prog="scansnap", description=__doc__, allow_abbrev=False)
    p.add_argument("--device", help="scanner address, or file:<state.json> for an offline copy")
    p.add_argument("--commit", action="store_true", help="write for real (default: dry run)")
    p.add_argument("--key-file", help="file with the AES key (hex); else $SCANSNAP_AES_KEY, else ScanSnap Home's")
    p.add_argument("--iv-file", help="file with the AES IV (hex); else $SCANSNAP_AES_IV, else ScanSnap Home's")
    p.add_argument("--password-command",
                   help="command printing a password; {ref} is replaced, no shell")
    p.add_argument("--metrics-file", help="write Prometheus textfile metrics here (apply, status)")
    p.add_argument("--timeout", type=float, default=10.0, help="network timeout in seconds")
    p.add_argument("--host-id", help="client host_id, 16 hex (create, copy, delete, and any write to a scanner)")
    p.add_argument("--user-id", help="client user_id, 32 hex (create, copy, and any write to a scanner)")
    p.add_argument("--user-name", help="client user_name (create/copy)")
    p.add_argument("--host-address", default="",
                   help="host_address for new profiles (default: from an existing profile)")
    p.add_argument("--allow-foreign", action="store_true",
                   help="let delete and apply --prune act on other hosts' profiles "
                        "(for example the built-in defaults); off by default")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("discover").add_argument(
        "--broadcast", default="255.255.255.255", help="IPv4 broadcast address (UDP 52217)")
    sub.add_parser("status")
    sub.add_parser("list")
    sub.add_parser("backup").add_argument("file")
    sub.add_parser("restore").add_argument("file")
    c = sub.add_parser("create")
    c.add_argument("--name", required=True)
    c.add_argument("--server", required=True)
    c.add_argument("--folder", required=True)
    c.add_argument("--user", required=True)
    c.add_argument("--password-ref", required=True)
    c.add_argument("--domain", default="")
    c.add_argument("--paper-handling", choices=profiles.PAPER_HANDLING, help="default both")
    c.add_argument("--blank-page", action=argparse.BooleanOptionalAction,
                   help="the scanner drops blank sides; default yes")
    c.add_argument("--file-format", choices=sorted(profiles.FILE_FORMATS), help="default pdf")
    c.add_argument("--rotate", type=_rotation,
                   help="page rotation, the device's integer (PROTOCOL.md); default 0")
    cp = sub.add_parser("copy")
    cp.add_argument("src")
    cp.add_argument("dst")
    cp.add_argument("--folder")
    cp.add_argument("--server")
    d = sub.add_parser("delete")
    d.add_argument("name")
    a = sub.add_parser("apply")
    a.add_argument("spec")
    a.add_argument("--prune", action="store_true",
                   help="also remove this host's profiles that are not in the spec")
    return p


def _read_hex(path):
    if path:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    return None


def _keys(args):
    return crypto.load_key_material(_read_hex(args.key_file), _read_hex(args.iv_file))


def _scan_settings(args):
    """The scan_info fields the create options set."""
    given = {"paper_handling": args.paper_handling, "blank_page": args.blank_page,
             "file_format": profiles.FILE_FORMATS.get(args.file_format), "rotate": args.rotate}
    return {k: v for k, v in given.items() if v is not None}


def _need_password_command(args):
    if not args.password_command:
        raise spec.SpecError("--password-command is required")
    return args.password_command


def _show_plan(plan, commit, out):
    for c in plan.changes:
        out.write(f"{c.action:8} {c.name}{' (' + c.detail + ')' if c.detail else ''}\n")
    for w in plan.warnings:
        out.write(f"warning: {w}\n")
    if not plan.dirty:
        out.write("nothing to change\n")
    elif not commit:
        out.write("dry run: nothing written; add --commit to write\n")


def _write_metrics(path, ok, plan):
    if not path:
        return
    n = {a: sum(1 for c in plan.changes if c.action == a) if plan else 0
         for a in ("register", "create", "update", "delete", "keep")}
    lines = ["# TYPE scansnap_apply_changes gauge"]
    lines += [f'scansnap_apply_changes{{action="{a}"}} {v}' for a, v in n.items()]
    lines += ["# TYPE scansnap_apply_last_run_timestamp_seconds gauge",
              f"scansnap_apply_last_run_timestamp_seconds {int(time.time())}",
              "# TYPE scansnap_apply_success gauge", f"scansnap_apply_success {int(ok)}"]
    if ok:
        lines += ["# TYPE scansnap_apply_last_success_timestamp_seconds gauge",
                  f"scansnap_apply_last_success_timestamp_seconds {int(time.time())}"]
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, path)


def _write_status_metrics(path, up, state=None):
    if not path:
        return
    lines = ["# TYPE scansnap_device_up gauge", f"scansnap_device_up {int(up)}",
             "# TYPE scansnap_status_last_run_timestamp_seconds gauge",
             f"scansnap_status_last_run_timestamp_seconds {int(time.time())}"]
    if state is not None:
        lines += ["# TYPE scansnap_device_users gauge",
                  f"scansnap_device_users {len(profiles.users(state))}",
                  "# TYPE scansnap_device_profiles gauge",
                  f"scansnap_device_profiles {len(state['profiles'])}"]
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, path)


def _write(dev, state, out):
    dev.write(state)
    out.write("written\n")
    for n in dev.notes:
        out.write(f"note: {n}\n")


def _commit(dev, plan, commit, out):
    _show_plan(plan, commit, out)
    if commit and plan.dirty:
        _write(dev, plan.state, out)


def _identity(args):
    for flag, val in (("--host-id", args.host_id), ("--user-id", args.user_id),
                      ("--user-name", args.user_name)):
        if not val:
            raise profiles.ProfileError(f"{flag} is required")
    return profiles.Identity(args.host_id, args.user_id, args.user_name, args.host_address)


def run(argv, out=sys.stdout):
    args = _parser().parse_args(argv)
    plan = None
    try:
        if args.cmd == "discover":
            found = wire.discover(args.broadcast, args.timeout)
            for d in found:
                out.write(f"{d['ip']}\t{d['model']}\t{d['name']}\tpaired={d['paired_host_id']}\n")
            if not found:
                out.write("no scanner answered (one that holds a session stays silent)\n")
            return 0
        if not args.device:
            raise device.DeviceError("--device is required")
        s = spec.load(args.spec) if args.cmd == "apply" else None
        host_id = s["host_id"] if s else args.host_id
        user_id = s["user_id"] if s else args.user_id
        ident = wire.WireIdentity(host_id or "", user_id or "")
        dev = device.open_device(args.device, ident if host_id else None, args.timeout)
        if args.cmd == "status":
            try:
                name = dev.device_name() if hasattr(dev, "device_name") else args.device
                state = dev.read()
            except device.DeviceError:
                _write_status_metrics(args.metrics_file, False)
                raise
            _write_status_metrics(args.metrics_file, True, state)
            sel = profiles.selected(state)
            out.write(f"device\t{name}\nselected\t{sel}\n")
            for u in profiles.users(state):
                n = sum(1 for p in state["profiles"] if profiles.owner(p, state) == u.get("host_id"))
                mark = "*" if u.get("host_id") == sel else " "
                out.write(f"user{mark}\t{u.get('host_id')}\t{u.get('name')}\tprofiles={n}\n")
            return 0
        state = dev.read()
        cur = state["profiles"]
        if args.cmd == "list":
            for p in cur:
                nf = p.get(profiles.NF_KEY) or {}
                out.write(f"{p.get(profiles.NAME_KEY)}\ttype={p.get('prof_type')}"
                          f"\thost={profiles.owner(p, state)}\tfolder={nf.get('folder_path')}\n")
        elif args.cmd == "backup":
            with open(os.open(args.file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w",
                      encoding="utf-8") as f:
                json.dump(state, f, indent=2, sort_keys=True)
                f.write("\n")
            out.write(f"backed up {len(cur)} profiles, {len(profiles.users(state))} users\n")
        elif args.cmd == "restore":
            with open(args.file, encoding="utf-8") as f:
                new = device.check_state(json.load(f))
            out.write(f"restore: {len(new['profiles'])} profiles, "
                      f"{len(profiles.users(new))} users\n")
            if args.commit:
                _write(dev, new, out)
            else:
                out.write("dry run: nothing written; add --commit to write\n")
        elif args.cmd == "apply":
            key, iv = _keys(args)
            want = spec.build(s, key, iv, _need_password_command(args))
            plan = profiles.plan_apply(state, want, spec.identity(s), prune=args.prune,
                                       allow_foreign=args.allow_foreign,
                                       scan=spec.scan_settings(s))
            _commit(dev, plan, args.commit, out)
        elif args.cmd == "delete":
            if not args.host_id:
                raise profiles.ProfileError("--host-id is required")
            plan = profiles.plan_delete(state, args.name, args.host_id, args.allow_foreign)
            _commit(dev, plan, args.commit, out)
        else:
            ident = _identity(args)
            if args.cmd == "create":
                key, iv = _keys(args)
                pw = spec.fetch_password(_need_password_command(args), args.password_ref)
                new = profiles.build_network_folder(args.name, ident, args.server,
                                                    args.folder, args.user, pw, key, iv,
                                                    domain=args.domain,
                                                    scan=_scan_settings(args))
                plan = profiles.plan_create(state, new, ident)
            else:
                over = {"folder_path": args.folder, "server_host": args.server}
                plan = profiles.plan_copy(state, args.src, args.dst, ident, **over)
            _commit(dev, plan, args.commit, out)
    except (crypto.CryptoError, device.DeviceError, profiles.ProfileError, spec.SpecError,
            wire.ProtocolError, OSError, ValueError) as e:
        sys.stderr.write(f"scansnap: {e}\n")
        if args.cmd != "status":
            _write_metrics(args.metrics_file, False, plan)
        return 1
    if args.cmd == "apply":
        _write_metrics(args.metrics_file, True, plan)
    return 0


def main():
    sys.exit(run(sys.argv[1:]))
