"""Tests for scansnap, no network: cd scripts/scansnap && python3 -m unittest -v test_scansnap

State tests run on fixtures/state_get.json, crypto tests on fixtures/crypto_vectors.json
(a throwaway key, not the ScanSnap Home constant).
"""

import contextlib
import copy
import datetime as dt
import io
import json
import os
import socket
import socketserver
import struct
import tempfile
import threading
import unittest

from scansnap import cli, crypto, device, profiles, spec, wire

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")


def load_fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)


KEY = bytes(range(32))
IV = bytes(range(16))
HOME = "1111111111111111"  # the selected host of the fixture
OTHER = "2222222222222222"
ME = "3333333333333333"
ME_UID = "C" * 32
ME_NAME = "scanner-sync"
IDENT = profiles.Identity(ME, ME_UID, ME_NAME)
ID_ARGS = ["--host-id", ME, "--user-id", ME_UID, "--user-name", ME_NAME]


def names(state):
    return [p["prof_name"] for p in state["profiles"]]


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = load_fixture("state_get.json")
        self.path = os.path.join(self.tmp.name, "dev.json")
        with open(self.path, "w") as f:
            json.dump(self.fixture, f)
        self.spec = os.path.join(self.tmp.name, "spec.json")
        with open(self.spec, "w") as f:
            json.dump({"host_id": ME, "user_id": ME_UID, "user_name": ME_NAME,
                       "server": {"address": "192.0.2.10"},
                       "profile": [{"name": "A", "folder_path": "S/A", "user": "ua",
                                    "password_ref": "ua"}]}, f)
        self.keyf = os.path.join(self.tmp.name, "k")
        self.ivf = os.path.join(self.tmp.name, "i")
        for path, value in ((self.keyf, KEY), (self.ivf, IV)):
            with open(path, "w") as f:
                f.write(value.hex())

    def run_cli(self, *argv, commit=False):
        out = io.StringIO()
        base = ["--device", f"file:{self.path}", "--key-file", self.keyf, "--iv-file", self.ivf,
                "--password-command", "printf %s secret-{ref}"]
        rc = cli.run(base + (["--commit"] if commit else []) + list(argv), out)
        return rc, out.getvalue()

    def state(self):
        with open(self.path) as f:
            return json.load(f)

    def built(self, name="A", folder="S/A"):
        return profiles.build_network_folder(name, IDENT, "192.0.2.10", folder, "u", "p", KEY, IV)

    def set_spec(self, scan=None, profile=None):
        """Rewrite the spec with a [scan] table and extra keys for profile A."""
        with open(self.spec) as f:
            s = json.load(f)
        s.pop("scan", None)
        if scan is not None:
            s["scan"] = scan
        base = {k: s["profile"][0][k] for k in ("name", "folder_path", "user", "password_ref")}
        s["profile"][0] = {**base, **(profile or {})}
        with open(self.spec, "w") as f:
            json.dump(s, f)

    @staticmethod
    def scan_values(state, key="rotate", name="A"):
        return [i[key] for p in state["profiles"] if p["prof_name"] == name
                for i in p["scan_info"]]

    SETTINGS = ("paper_handling", "blank_page", "file_format", "rotate")

    def settings_of(self, state, name="A"):
        """The four managed scan settings of a profile."""
        return tuple(self.scan_values(state, k, name)[0] for k in self.SETTINGS)


class TestCrypto(Base):
    def test_round_trip_and_deterministic(self):
        a = crypto.encrypt_field("pässword", KEY, IV)
        self.assertEqual(a, crypto.encrypt_field("pässword", KEY, IV))
        self.assertEqual(crypto.decrypt_field(a, KEY, IV), "pässword")

    def test_padding_boundary(self):
        for n in (0, 15, 16, 17):
            self.assertEqual(crypto.decrypt_field(crypto.encrypt_field("x" * n, KEY, IV), KEY, IV),
                             "x" * n)

    def test_bad_blob(self):
        with self.assertRaises(crypto.CryptoError):
            crypto.decrypt_field("not base64!", KEY, IV)

    def test_key_material(self):
        self.assertEqual(crypto.load_key_material(KEY.hex(), IV.hex(), env={}), (KEY, IV))
        self.assertEqual(crypto.load_key_material(env={}),
                         (crypto.SCANSNAP_HOME_KEY, crypto.SCANSNAP_HOME_IV))
        with self.assertRaises(crypto.CryptoError):
            crypto.load_key_material(KEY.hex(), env={})

    def test_builtin_key_matches_capture(self):
        # Blobs ScanSnap Home wrote for the dummy passwords of two test profiles.
        k, i = crypto.SCANSNAP_HOME_KEY, crypto.SCANSNAP_HOME_IV
        self.assertEqual(crypto.encrypt_field("scantest1", k, i), "KaCUEpAUE/WSU3XuSsOeAw==")
        self.assertEqual(crypto.encrypt_field("scantest2", k, i), "S00fQCSrD5DwjoiKV+Dg+g==")

    def test_vectors(self):
        # The vector's "hex" strings are 32 and 16 characters: used as ASCII, they are
        # exactly an AES-256 key and a CBC IV.
        v = load_fixture("crypto_vectors.json")
        key, iv = v["key_hex"].encode("ascii"), v["iv_hex"].encode("ascii")
        for case in v["cases"]:
            self.assertEqual(crypto.encrypt_field(case["plaintext"], key, iv), case["blob"])
            self.assertEqual(crypto.decrypt_field(case["blob"], key, iv), case["plaintext"])

    def test_fixture_profile_blobs_match_vectors(self):
        v = load_fixture("crypto_vectors.json")
        blobs = {c["plaintext"]: c["blob"] for c in v["cases"]}
        nf = next(p for p in self.fixture["profiles"]
                  if p["prof_name"] == "Example Folder")["network_folder_info"]
        self.assertEqual(nf["user"], blobs["exampleuser"])
        self.assertEqual(nf["password"], blobs["example-pw"])


class TestState(Base):
    def test_parse_envelope(self):
        st = device.check_state(self.fixture)
        self.assertEqual([u["host_id"] for u in profiles.users(st)], [HOME, OTHER])
        self.assertEqual(profiles.selected(st), HOME)
        self.assertEqual(len(st["profiles"]), 7)

    def test_old_envelope_rejected(self):
        with self.assertRaises(device.DeviceError):
            device.check_state({"users": [], "profiles": []})

    def test_ownership(self):
        st = self.fixture
        by = {p["prof_name"]: p for p in st["profiles"]}
        self.assertEqual(profiles.owner(by["Example Folder"], st), HOME)
        self.assertEqual(profiles.owner(by["Foreign Folder"], st), OTHER)
        self.assertEqual(profiles.owner(by["Receipts"], st), HOME)  # via user_name
        self.assertEqual(by["Receipts"]["prof_type"], profiles.PROF_TYPE_HOME)
        self.assertIsNone(profiles.owner({"user_name": "nobody"}, st))

    def test_round_trip_unchanged(self):
        dev = device.FileDevice(self.path)
        st = dev.read()
        self.assertEqual(st, self.fixture)
        dev.write(st)
        self.assertEqual(dev.read(), self.fixture)

    def test_empty_apply_changes_nothing(self):
        plan = profiles.plan_apply(self.fixture, [], IDENT)
        self.assertFalse(plan.dirty)
        self.assertEqual(plan.state, self.fixture)

    def test_plans_do_not_mutate_input(self):
        before = copy.deepcopy(self.fixture)
        profiles.plan_apply(self.fixture, [self.built()], IDENT)
        profiles.plan_delete(self.fixture, "Receipts", HOME, allow_foreign=True)
        self.assertEqual(self.fixture, before)


class TestProfiles(Base):
    def test_build_ip_and_hostname(self):
        ip = profiles.build_network_folder("n", IDENT, "192.0.2.1", "f", "u", "p", KEY, IV)
        self.assertEqual(ip["network_folder_info"]["ip_address"], "192.0.2.1")
        self.assertEqual(ip["network_folder_info"]["server_host"], "192.0.2.1")
        v6 = profiles.build_network_folder("n", IDENT, "2001:db8::1", "f", "u", "p", KEY, IV)
        self.assertEqual(v6["network_folder_info"]["ip_address"], "2001:db8::1")
        name = profiles.build_network_folder("n", IDENT, "nas.example", "f", "u", "p", KEY, IV)
        self.assertEqual(name["network_folder_info"]["ip_address"], "")
        self.assertEqual(name["network_folder_info"]["server_host"], "nas.example")

    def test_apply_ignores_fields_the_scanner_normalizes(self):
        st = profiles.plan_apply(self.fixture, [self.built()], IDENT).state
        for p in st["profiles"]:
            if p.get(profiles.NAME_KEY) == "A":
                p[profiles.NF_KEY]["ip_address"] = ""
                p[profiles.NF_KEY]["isRequestAuth"] = 0
        again = profiles.plan_apply(st, [self.built()], IDENT)
        self.assertFalse(again.dirty)
        moved = self.built()
        moved[profiles.NF_KEY]["folder_path"] = "S/B"
        plan = profiles.plan_apply(st, [moved], IDENT)
        self.assertEqual([c.detail for c in plan.changes if c.action == "update"],
                         ["changed: folder_path"])

    def test_request_auth_is_an_integer(self):
        nf = self.built()[profiles.NF_KEY]
        self.assertIs(type(nf["isRequestAuth"]), int)
        self.assertEqual(nf["isRequestAuth"], 1)

    def test_built_profile_has_the_fixture_field_set(self):
        ref = next(p for p in self.fixture["profiles"] if p["prof_name"] == "Example Folder")
        new = self.built()
        self.assertEqual(set(new), set(ref))
        self.assertEqual(set(new["network_folder_info"]), set(ref["network_folder_info"]))
        self.assertEqual(set(new["scan_info"][0]), set(ref["scan_info"][0]))
        self.assertEqual(new["prof_type"], 3)
        self.assertEqual(new["network_folder_info"]["host_id"], ME)
        self.assertEqual((new["user_id"], new["user_name"]), (ME_UID, ME_NAME))
        self.assertRegex(new["prof_id"], r"^[0-9A-F]{32}$")

    def test_identity_validated(self):
        for args in (("short", ME_UID, "n"), (ME, "short", "n"), (ME, ME_UID, "")):
            with self.assertRaises(profiles.ProfileError):
                profiles.Identity(*args)

    def test_apply_registers_and_places(self):
        plan = profiles.plan_apply(self.fixture, [self.built()], IDENT)
        self.assertEqual([c.action for c in plan.changes], ["register", "create"])
        self.assertEqual([u["host_id"] for u in profiles.users(plan.state)], [HOME, OTHER, ME])
        new = plan.profiles[-1]
        self.assertEqual(new["disp_order"], 8)
        self.assertEqual(new["host_address"], "203.0.113.5")
        self.assertEqual(plan.profiles[:-1], self.fixture["profiles"])
        self.assertEqual(plan.state["conn_user"]["select"], self.fixture["conn_user"]["select"])
        self.assertEqual(plan.state["version"], self.fixture["version"])

    def test_registered_client_is_not_registered_again(self):
        first = profiles.plan_apply(self.fixture, [self.built()], IDENT).state
        second = profiles.plan_apply(first, [self.built(), self.built("B", "S/B")], IDENT)
        self.assertEqual([c.action for c in second.changes], ["keep", "create"])
        self.assertEqual(len(profiles.users(second.state)), 3)

    def test_foreign_name_collision_refused(self):
        with self.assertRaises(profiles.ProfileError):
            profiles.plan_apply(self.fixture, [self.built("Foreign Folder")], IDENT)
        with self.assertRaises(profiles.ProfileError):
            profiles.plan_apply(self.fixture, [self.built("Foreign Folder")], IDENT,
                                prune=True, allow_foreign=True)

    def test_update_keeps_identity_of_existing_profile(self):
        first = profiles.plan_apply(self.fixture, [self.built()], IDENT).state
        plan = profiles.plan_apply(first, [self.built(folder="S/B")], IDENT)
        self.assertEqual([c.action for c in plan.changes], ["update"])
        self.assertEqual(plan.changes[0].detail, "changed: folder_path")
        old, new = first["profiles"][-1], plan.profiles[-1]
        self.assertEqual(new["prof_id"], old["prof_id"])
        self.assertEqual(new["disp_order"], old["disp_order"])
        self.assertEqual(new["network_folder_info"]["folder_path"], "S/B")

    def test_build_scan_settings(self):
        default = self.built()
        self.assertEqual(self.settings_of({"profiles": [default]}), ("both", True, 2, 0))
        new = profiles.build_network_folder(
            "A", IDENT, "192.0.2.1", "f", "u", "p", KEY, IV,
            scan={"paper_handling": "single", "blank_page": False, "file_format": 1, "rotate": 4})
        self.assertEqual(self.settings_of({"profiles": [new]}), ("single", False, 1, 4))
        self.assertEqual(set(new["scan_info"][0]), set(default["scan_info"][0]))

    def test_apply_leaves_scan_settings_alone_unless_set(self):
        first = profiles.plan_apply(self.fixture, [self.built()], IDENT).state
        first["profiles"][-1]["scan_info"][0].update(
            paper_handling="single", blank_page=False, file_format=1, rotate=4)
        plan = profiles.plan_apply(first, [self.built()], IDENT)
        self.assertEqual([c.action for c in plan.changes], ["keep"])
        self.assertEqual(self.settings_of(plan.state), ("single", False, 1, 4))
        self.assertFalse(profiles.plan_apply(first, [self.built()], IDENT,
                                             scan={"A": {"rotate": 4}}).dirty)

    def test_apply_updates_scan_settings(self):
        first = profiles.plan_apply(self.fixture, [self.built()], IDENT).state
        first["profiles"][-1]["scan_info"][0]["unknown_field"] = "kept"
        plan = profiles.plan_apply(first, [self.built()], IDENT, scan={"A": {"rotate": 4}})
        self.assertEqual([(c.action, c.detail) for c in plan.changes],
                         [("update", "changed: rotate")])
        self.assertEqual(self.settings_of(plan.state), ("both", True, 2, 4))
        self.assertEqual(plan.profiles[-1]["scan_info"][0]["unknown_field"], "kept")
        self.assertEqual(self.settings_of(first), ("both", True, 2, 0))  # input not mutated
        others = {"paper_handling": "single", "blank_page": False, "file_format": 1}
        plan = profiles.plan_apply(first, [self.built()], IDENT, scan={"A": others})
        self.assertEqual(plan.changes[0].detail,
                         "changed: blank_page, file_format, paper_handling")
        self.assertEqual(self.settings_of(plan.state), ("single", False, 1, 0))
        both = profiles.plan_apply(first, [self.built(folder="S/B")], IDENT,
                                   scan={"A": {"rotate": 4}})
        self.assertEqual(both.changes[0].detail, "changed: folder_path, rotate")

    def test_delete_foreign_refused_by_default(self):
        for n in ("Foreign Folder", "Receipts"):
            with self.assertRaises(profiles.ProfileError):
                profiles.plan_delete(self.fixture, n, ME)

    def test_delete_foreign_with_opt_in(self):
        plan = profiles.plan_delete(self.fixture, "Receipts", HOME, allow_foreign=True)
        self.assertNotIn("Receipts", names(plan.state))
        self.assertEqual(len(plan.profiles), 6)
        self.assertEqual(plan.state["conn_user"], self.fixture["conn_user"])
        self.assertEqual(plan.warnings, [])

    def test_delete_own_needs_no_opt_in(self):
        plan = profiles.plan_delete(self.fixture, "Example Folder", HOME)
        self.assertNotIn("Example Folder", names(plan.state))

    def test_prune_leaves_foreign_unless_opted_in(self):
        mine = profiles.plan_apply(self.fixture, [self.built()], IDENT).state
        keep = profiles.plan_apply(mine, [], IDENT, prune=True)
        self.assertEqual(names(keep.state), names(self.fixture))
        both = profiles.plan_apply(mine, [], IDENT, prune=True, allow_foreign=True)
        self.assertEqual(names(both.state), [])

    def test_warns_when_selected_host_owns_nothing(self):
        st = copy.deepcopy(self.fixture)
        st["profiles"] = [p for p in st["profiles"] if profiles.owner(p, st) == OTHER]
        plan = profiles.plan_create(st, self.built(), IDENT)
        self.assertEqual(len(plan.warnings), 1)

    def test_copy(self):
        plan = profiles.plan_copy(self.fixture, "Foreign Folder", "Copy", IDENT, folder_path="g")
        new = plan.profiles[-1]
        self.assertEqual(new["prof_name"], "Copy")
        self.assertEqual(new["network_folder_info"]["host_id"], ME)
        self.assertEqual(new["network_folder_info"]["folder_path"], "g")
        self.assertEqual((new["user_id"], new["user_name"]), (ME_UID, ME_NAME))
        self.assertNotEqual(new["prof_id"], "90B873208E01FEB78F542738A6B091D8")
        self.assertEqual(plan.profiles[:-1], self.fixture["profiles"])
        with self.assertRaises(profiles.ProfileError):
            profiles.plan_copy(self.fixture, "Receipts", "X", IDENT)


class TestCli(Base):
    def test_apply_dry_run_writes_nothing(self):
        rc, out = self.run_cli("apply", self.spec)
        self.assertEqual(rc, 0)
        self.assertIn("register scanner-sync", out)
        self.assertIn("create   A", out)
        self.assertIn("dry run", out)
        self.assertEqual(self.state(), self.fixture)

    def test_apply_commit_preserves_others_and_is_idempotent(self):
        self.assertEqual(self.run_cli("apply", self.spec, commit=True)[0], 0)
        st = self.state()
        for p in self.fixture["profiles"]:
            self.assertIn(p, st["profiles"])
        self.assertEqual(len(st["profiles"]), 8)
        self.assertEqual(profiles.users(st)[:2], profiles.users(self.fixture))
        self.assertEqual(len(profiles.users(st)), 3)
        rc, out = self.run_cli("apply", self.spec, commit=True)
        self.assertIn("nothing to change", out)
        self.assertEqual(self.state(), st)

    def test_apply_rotate_from_the_spec(self):
        self.set_spec(scan={"rotate": 4})
        self.assertEqual(self.run_cli("apply", self.spec, commit=True)[0], 0)
        self.assertEqual(self.scan_values(self.state()), [4])
        self.set_spec()  # no field: the device's value stays
        rc, out = self.run_cli("apply", self.spec, commit=True)
        self.assertIn("nothing to change", out)
        self.assertEqual(self.scan_values(self.state()), [4])
        self.set_spec(scan={"rotate": 4}, profile={"rotate": 2})  # the profile wins
        rc, out = self.run_cli("apply", self.spec, commit=True)
        self.assertIn("update   A (changed: rotate)", out)
        self.assertEqual(self.scan_values(self.state()), [2])

    def test_apply_scan_settings_from_the_spec(self):
        self.set_spec(scan={"paper_handling": "single", "file_format": "jpeg"},
                      profile={"blank_page": False})
        self.assertEqual(self.run_cli("apply", self.spec, commit=True)[0], 0)
        self.assertEqual(self.settings_of(self.state()), ("single", False, 1, 0))
        self.set_spec()  # no fields: the device's values stay
        rc, out = self.run_cli("apply", self.spec, commit=True)
        self.assertIn("nothing to change", out)
        self.assertEqual(self.settings_of(self.state()), ("single", False, 1, 0))
        self.set_spec(scan={"paper_handling": "single", "file_format": "pdf"},
                      profile={"paper_handling": "both"})  # the profile wins
        rc, out = self.run_cli("apply", self.spec, commit=True)
        self.assertIn("update   A (changed: file_format, paper_handling)", out)
        self.assertEqual(self.settings_of(self.state()), ("both", False, 2, 0))

    def test_apply_rejects_a_bad_rotate(self):
        self.set_spec(scan={"rotate": -1})
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(self.run_cli("apply", self.spec, commit=True)[0], 1)
        self.assertIn("rotate", err.getvalue())
        self.assertEqual(self.state(), self.fixture)

    def test_create_rotate(self):
        create = [*ID_ARGS, "create", "--server", "192.0.2.1", "--folder", "f", "--user", "u",
                  "--password-ref", "r"]
        self.assertEqual(self.run_cli(*create, "--name", "C", commit=True)[0], 0)
        self.assertEqual(self.run_cli(*create, "--name", "D", "--rotate", "4", commit=True)[0], 0)
        self.assertEqual(self.scan_values(self.state(), name="C"), [0])
        self.assertEqual(self.scan_values(self.state(), name="D"), [4])
        for bad in ("-1", "4.0", "x", ""):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.run_cli(*create, "--name", "E", "--rotate", bad, commit=True)
        self.assertNotIn("E", names(self.state()))

    def test_create_scan_settings(self):
        create = [*ID_ARGS, "create", "--server", "192.0.2.1", "--folder", "f", "--user", "u",
                  "--password-ref", "r"]
        rc, _ = self.run_cli(*create, "--name", "C", "--paper-handling", "single",
                             "--no-blank-page", "--file-format", "jpeg", "--rotate", "4",
                             commit=True)
        self.assertEqual(rc, 0)
        self.assertEqual(self.settings_of(self.state(), "C"), ("single", False, 1, 4))
        rc, _ = self.run_cli(*create, "--name", "D", "--blank-page", "--file-format", "pdf",
                             commit=True)
        self.assertEqual(rc, 0)
        self.assertEqual(self.settings_of(self.state(), "D"), ("both", True, 2, 0))
        for bad in (("--paper-handling", "duplex"), ("--file-format", "tiff"),
                    ("--file-format", "1")):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.run_cli(*create, "--name", "E", *bad, commit=True)
        self.assertNotIn("E", names(self.state()))

    def test_output_has_no_secret(self):
        rc, out = self.run_cli("apply", self.spec, commit=True)
        self.assertNotIn("secret-ua", out)
        rc, out = self.run_cli("list")
        self.assertNotIn("secret-ua", out)
        self.assertIn("Receipts\ttype=0\thost=" + HOME, out)

    def test_prune(self):
        self.run_cli("apply", self.spec, commit=True)
        with open(self.spec) as f:
            s = json.load(f)
        s["profile"] = []
        with open(self.spec, "w") as f:
            json.dump(s, f)
        self.run_cli("apply", self.spec, "--prune", commit=True)
        self.assertEqual(names(self.state()), names(self.fixture))

    def test_copy_delete_create(self):
        rc, _ = self.run_cli(*ID_ARGS, "create", "--name", "C", "--server", "192.0.2.1",
                             "--folder", "f", "--user", "u", "--password-ref", "r", commit=True)
        self.assertEqual(rc, 0)
        rc, _ = self.run_cli(*ID_ARGS, "copy", "C", "D", "--folder", "g", commit=True)
        self.assertEqual(rc, 0)
        d = [p for p in self.state()["profiles"] if p["prof_name"] == "D"][0]
        self.assertEqual(d["network_folder_info"]["folder_path"], "g")
        rc, _ = self.run_cli("--host-id", ME, "delete", "C", commit=True)
        self.assertEqual(rc, 0)
        self.assertNotIn("C", names(self.state()))
        rc, _ = self.run_cli("--host-id", ME, "delete", "Foreign Folder", commit=True)
        self.assertEqual(rc, 1)
        self.assertIn("Foreign Folder", names(self.state()))

    def test_delete_foreign_needs_flag(self):
        rc, out = self.run_cli("--host-id", ME, "--allow-foreign", "delete", "Receipts")
        self.assertEqual(rc, 0)
        self.assertIn("delete   Receipts", out)
        self.assertIn("Receipts", names(self.state()))  # dry run
        rc, _ = self.run_cli("--host-id", ME, "--allow-foreign", "delete", "Receipts", commit=True)
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.state()["profiles"]), 6)

    def test_create_needs_identity(self):
        rc, _ = self.run_cli("--host-id", ME, "create", "--name", "C", "--server", "192.0.2.1",
                             "--folder", "f", "--user", "u", "--password-ref", "r")
        self.assertEqual(rc, 1)

    def test_backup_restore_round_trip(self):
        self.run_cli("apply", self.spec, commit=True)
        before = self.state()
        bak = os.path.join(self.tmp.name, "bak.json")
        self.run_cli("backup", bak)
        self.run_cli("--host-id", ME, "delete", "A", commit=True)
        self.assertNotEqual(self.state(), before)
        self.run_cli("restore", bak)
        self.assertNotEqual(self.state(), before)  # dry run
        self.run_cli("restore", bak, commit=True)
        self.assertEqual(self.state(), before)

    def test_metrics(self):
        m = os.path.join(self.tmp.name, "m.prom")
        self.run_cli("--metrics-file", m, "apply", self.spec, commit=True)
        with open(m) as f:
            text = f.read()
        self.assertIn("scansnap_apply_success 1", text)
        self.assertIn('scansnap_apply_changes{action="create"} 1', text)

    def test_status_on_a_file(self):
        rc, out = self.run_cli("status")
        self.assertEqual(rc, 0)
        self.assertIn(f"selected\t{HOME}", out)




# ---- wire protocol ----------------------------------------------------------


class TestWire(unittest.TestCase):
    """Byte vectors: fixtures/wire_vectors.json (scansnack's anonymised pairing capture)."""

    @classmethod
    def setUpClass(cls):
        cls.v = load_fixture("wire_vectors.json")

    def test_register_body_matches_capture(self):
        r = self.v["register"]
        for flag, key, t in ((5, "flag5_body", "time"), (0, "flag0_body", "time_flag0")):
            now = dt.datetime.fromisoformat(r[t])
            body = wire.register_body(r["host_id"], r["host_ip"], r["host_port"], flag, now)
            self.assertEqual(body.hex(), r[key])

    def test_register_body_ipv6_host_leaves_ipv4_field_empty(self):
        body = wire.register_body(ME, "2001:db8::5", flag=5)
        self.assertEqual(body[12:16], bytes(4))
        self.assertEqual(body[76:84].hex(), ME)

    def test_register_ok_reply_is_not_an_error(self):
        status = wire.frame_status(bytes.fromhex(self.v["register"]["reply"]))
        self.assertEqual(status, 0x01000000)
        self.assertFalse(wire.is_error(status))
        for bad in (wire.STATUS_WRONG_STATE, wire.STATUS_NOT_SELECTED, wire.STATUS_REJECTED):
            self.assertTrue(wire.is_error(bad))

    def test_get_request_and_reply(self):
        self.assertEqual(wire.json_body(wire.SUB_GET).hex(), self.v["get_request_body"])
        sub, doc, status = wire.parse_json_reply(bytes.fromhex(self.v["get_reply"]))
        self.assertEqual((sub, status), (wire.SUB_GET, 0))
        self.assertIn("select", doc["conn_user"])

    def test_announce_body_matches_capture(self):
        payload = {"host_address": "192.168.178.37", "function_level": 2,
                   "current_user_id": "0" * 31 + "1", "host_port": 55265, "version": 1}
        self.assertEqual(wire.json_body(wire.SUB_ANNOUNCE, payload).hex(),
                         self.v["announce_request_body"])

    def test_acks(self):
        for key, sub in (("set_ack_reply", wire.SUB_SET), ("announce_ack_reply", wire.SUB_ANNOUNCE)):
            self.assertEqual(wire.parse_json_reply(bytes.fromhex(self.v[key])), (sub, None, 0))
        frame = wire.json_reply(wire.SUB_SET, status=wire.STATUS_REJECTED)
        self.assertEqual(wire.parse_json_reply(frame), (wire.SUB_SET, None, wire.STATUS_REJECTED))
        err = wire.server_frame(status=wire.STATUS_WRONG_STATE)
        self.assertEqual(wire.parse_json_reply(err)[2], wire.STATUS_WRONG_STATE)

    def test_json_round_trip(self):
        doc = {"a": "ä", "n": [1, 2]}
        self.assertEqual(wire.parse_json_body(wire.json_body(wire.SUB_SET, doc)), (wire.SUB_SET, doc))
        self.assertEqual(wire.parse_json_reply(wire.json_reply(wire.SUB_GET, doc)),
                         (wire.SUB_GET, doc, 0))

    def test_client_frame_layout(self):
        mac = wire.mac_for(ME)
        f = wire.client_frame(wire.CMD_12, mac, extra=1)
        self.assertEqual(len(f), 32)
        self.assertEqual(f[:8], struct.pack(">I", 32) + b"ssNR")
        self.assertEqual(struct.unpack_from(">I", f, 8)[0], 0x12)
        self.assertEqual(f[16:22], mac)
        self.assertEqual(struct.unpack_from(">I", f, 24)[0], 1)

    def test_status_text(self):
        self.assertIn("log in to the network folder", wire.status_text(0x01010000))
        self.assertIn("unknown", wire.status_text(0x01000000))
        self.assertIn("not selected", wire.status_text(wire.STATUS_NOT_SELECTED))

    def test_greeting_is_a_bare_header(self):
        g = bytes.fromhex(self.v["greeting_ix1600"])
        self.assertEqual(g, wire.server_frame())

    def test_mac_is_stable_and_locally_administered(self):
        self.assertEqual(wire.mac_for(ME), wire.mac_for(ME))
        self.assertNotEqual(wire.mac_for(ME), wire.mac_for(HOME))
        self.assertEqual(wire.mac_for(ME)[0] & 0x03, 0x02)

    def test_device_name_and_discovery_reply(self):
        name = bytes.fromhex(self.v["device_name_reply"])[16:80].split(b"\0")[0]
        self.assertEqual(name, b"iX1500-TEST000000")
        r = wire.parse_probe_reply(bytes.fromhex(self.v["discovery_reply"]))
        self.assertEqual((r["scan_port"], r["control_port"]), (53218, 53219))
        self.assertTrue(r["model"].startswith("ScanSnap"))
        self.assertIsNone(wire.parse_probe_reply(b"short"))

    def test_probe_frame(self):
        f = wire.probe_frame("192.0.2.1", wire.mac_for(ME), 40000)
        self.assertEqual(len(f), 32)
        self.assertEqual(f[:4], b"ssNR")
        self.assertEqual(struct.unpack_from(">HH", f, 22), (40000, 0x0100))

    def test_split_address(self):
        cases = {"192.0.2.5": ("192.0.2.5", 53219), "scanner:1234": ("scanner", 1234),
                 "[2001:db8::5]:99": ("2001:db8::5", 99), "[2001:db8::5]": ("2001:db8::5", 53219),
                 "2001:db8::5": ("2001:db8::5", 53219)}
        for target, want in cases.items():
            self.assertEqual(wire.split_address(target), want)


class FakeScanner:
    """A control-channel server with the iX1600's behaviour (PROTOCOL.md):
    0x0110 is accepted only while pairing, leaving pairing answers fffffff9 for
    a host that is not selected, and the read-back normalises ip_address and
    isRequestAuth."""

    def __init__(self, state, family=socket.AF_INET, reject_set=None):
        self.state = copy.deepcopy(state)
        self.pairing = False
        self.log = []
        self.reject_set = reject_set
        fake = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.sendall(wire.server_frame())
                head = wire.recv_exact(self.request, 8)
                n = struct.unpack(">I", head[:4])[0]
                frame = head + wire.recv_exact(self.request, n - 8)
                self.request.sendall(fake.answer(frame))

        class Server(socketserver.ThreadingTCPServer):
            address_family = family
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.address = (f"[::1]:{self.port}" if family == socket.AF_INET6
                        else f"127.0.0.1:{self.port}")
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def visible(self):
        st = copy.deepcopy(self.state)
        for p in st["profiles"]:
            nf = p.get(profiles.NF_KEY)
            if nf:
                nf["ip_address"], nf["isRequestAuth"] = "", 0
        return st

    def answer(self, frame):
        cmd = struct.unpack_from(">I", frame, 8)[0]
        body = frame[32:]
        if cmd == wire.CMD_JSON:
            sub, doc = wire.parse_json_body(body)
            self.log.append(sub)
            if sub == wire.SUB_GET:
                return wire.json_reply(sub, self.visible())
            if sub == wire.SUB_SET:
                if not self.pairing:
                    return wire.server_frame(status=wire.STATUS_WRONG_STATE)
                if self.reject_set:
                    return wire.json_reply(sub, status=self.reject_set)
                self.state = doc
            return wire.json_reply(sub)
        self.log.append(cmd)
        if cmd == wire.CMD_REGISTER:
            flag = struct.unpack_from(">I", body, 4)[0]
            self.log[-1] = (cmd, flag)
            if flag == wire.FLAG_PAIR:
                self.pairing = True
                return wire.server_frame(bytes(4), status=0x01000000)
            self.pairing = False
            sel = profiles.selected(self.state)
            ok = body[76:84].hex() == sel
            return wire.server_frame(bytes(4), status=0x01000000 if ok else wire.STATUS_NOT_SELECTED)
        if cmd == wire.CMD_DEVICE_NAME:
            return wire.server_frame(b"iX1600-TEST".ljust(64, b"\0"))
        if cmd == wire.CMD_STATE:
            return wire.server_frame(struct.pack(">I", 3) + bytes(12))
        return wire.server_frame()


WRITE_SEQUENCE = [wire.CMD_DEVICE_NAME, wire.SUB_GET, wire.CMD_STATE, wire.CMD_12,
                  (wire.CMD_REGISTER, 5), wire.SUB_SET, wire.SUB_ANNOUNCE, wire.CMD_STATE,
                  wire.CMD_12, (wire.CMD_REGISTER, 0), wire.SUB_GET]


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TestNetworkDevice(Base):
    family = socket.AF_INET

    def setUp(self):
        super().setUp()
        try:
            self.fake = FakeScanner(self.fixture, self.family)
        except OSError as e:
            self.skipTest(f"no loopback for {self.family!r}: {e}")
        self.addCleanup(self.fake.close)
        self.ident = wire.WireIdentity(ME, ME_UID)

    def dev(self, ident=True):
        return device.open_device(self.fake.address, self.ident if ident else None, timeout=5)

    def test_read_needs_no_registration(self):
        st = self.dev(ident=False).read()
        self.assertEqual(self.fake.log, [wire.SUB_GET])
        self.assertIn("Foreign Folder", names(st))

    def test_write_sequence_and_note(self):
        dev = self.dev()
        st = dev.read()
        self.fake.log.clear()
        plan = profiles.plan_create(st, self.built(), IDENT)
        dev.write(plan.state)
        self.assertEqual([wire.CMD_DEVICE_NAME] + self.fake.log, WRITE_SEQUENCE)
        self.assertFalse(self.fake.pairing)
        self.assertIn("A", names(self.fake.state))
        self.assertTrue(any("not selected" in n for n in dev.notes))

    def test_rejected_write_still_leaves_pairing(self):
        self.fake.reject_set = wire.STATUS_REJECTED
        dev = self.dev()
        st = dev.read()
        with self.assertRaises(device.DeviceError) as cm:
            dev.write(profiles.plan_create(st, self.built(), IDENT).state)
        self.assertIn("rejected", str(cm.exception))
        self.assertFalse(self.fake.pairing)
        self.assertEqual(self.fake.log[-1], (wire.CMD_REGISTER, 0))

    def test_write_refused_if_changed_since_read(self):
        dev = self.dev()
        st = dev.read()
        self.fake.state["version"] = 99
        with self.assertRaises(device.DeviceError):
            dev.write(st)
        self.assertNotIn(wire.SUB_SET, self.fake.log)

    def test_write_needs_identity(self):
        dev = self.dev(ident=False)
        with self.assertRaises(device.DeviceError):
            dev.write(dev.read())

    def test_cli_apply_status_and_metrics(self):
        m = os.path.join(self.tmp.name, "m.prom")
        out = io.StringIO()
        base = ["--device", self.fake.address, "--key-file", self.keyf, "--iv-file", self.ivf,
                "--password-command", "printf %s secret-{ref}", "--timeout", "5"]
        self.assertEqual(cli.run(base + ["--commit", "apply", self.spec], out), 0)
        self.assertIn("written", out.getvalue())
        self.assertIn("note:", out.getvalue())
        self.assertNotIn("secret-", out.getvalue())
        self.assertIn("A", names(self.fake.state))
        out = io.StringIO()
        self.assertEqual(cli.run(base + ["--commit", "apply", self.spec], out), 0)
        self.assertIn("nothing to change", out.getvalue())
        out = io.StringIO()
        self.assertEqual(cli.run(base + ["--metrics-file", m, "status"], out), 0)
        self.assertIn("device\tiX1600-TEST", out.getvalue())
        with open(m) as f:
            self.assertIn("scansnap_device_up 1", f.read())

    def test_cli_apply_rotate(self):
        base = ["--device", self.fake.address, "--key-file", self.keyf, "--iv-file", self.ivf,
                "--password-command", "printf %s secret-{ref}", "--timeout", "5"]
        self.assertEqual(cli.run(base + ["--commit", "apply", self.spec], io.StringIO()), 0)
        self.set_spec(scan={"rotate": 4})
        out = io.StringIO()
        self.assertEqual(cli.run(base + ["--commit", "apply", self.spec], out), 0)
        self.assertIn("update   A (changed: rotate)", out.getvalue())
        self.assertEqual(self.scan_values(self.fake.state), [4])
        out = io.StringIO()
        self.assertEqual(cli.run(base + ["apply", self.spec], out), 0)
        self.assertIn("nothing to change", out.getvalue())

    def test_status_down(self):
        m = os.path.join(self.tmp.name, "m.prom")
        self.fake.close()
        rc = cli.run(["--device", self.fake.address, "--timeout", "1", "--metrics-file", m,
                      "status"], io.StringIO())
        self.assertEqual(rc, 1)
        with open(m) as f:
            self.assertIn("scansnap_device_up 0", f.read())


class TestNetworkDeviceIPv6(TestNetworkDevice):
    family = socket.AF_INET6


class TestSpec(unittest.TestCase):
    def test_password_command_failure_hides_output(self):
        with self.assertRaises(spec.SpecError) as cm:
            spec.fetch_password("sh -c 'echo topsecret >&2; exit 1' {ref}", "r")
        self.assertNotIn("topsecret", str(cm.exception))

    def test_bad_identity_in_spec(self):
        with self.assertRaises(spec.SpecError):
            spec.identity({"host_id": "x", "user_id": "y", "user_name": "z"})

    def load(self, text, suffix=".json"):
        with tempfile.NamedTemporaryFile("w", suffix=suffix) as f:
            f.write(text)
            f.flush()
            return spec.load(f.name)

    def data(self, *extra, **top):
        """A spec with one profile per dict in `extra`, named p0, p1, ..."""
        profs = [{"name": f"p{n}", "folder_path": "f", "user": "u", "password_ref": "r", **e}
                 for n, e in enumerate(extra or ({},))]
        return json.dumps({"host_id": ME, "user_id": ME_UID, "user_name": ME_NAME,
                           "server": {"address": "192.0.2.10"}, "profile": profs, **top})

    def test_scan_settings(self):
        def settings(*extra, **top):
            return spec.scan_settings(self.load(self.data(*extra, **top)))

        self.assertEqual(settings(), {})
        self.assertEqual(settings({}, scan={}), {})
        self.assertEqual(settings({}, {"rotate": 2}), {"p1": {"rotate": 2}})
        self.assertEqual(
            settings({}, {"rotate": 0, "blank_page": True, "file_format": "jpeg"},
                     scan={"rotate": 4, "blank_page": False, "file_format": "pdf",
                           "paper_handling": "single"}),
            {"p0": {"rotate": 4, "blank_page": False, "file_format": 2,
                    "paper_handling": "single"},
             "p1": {"rotate": 0, "blank_page": True, "file_format": 1,
                    "paper_handling": "single"}})

    def test_scan_settings_from_toml(self):
        text = (f'host_id = "{ME}"\nuser_id = "{ME_UID}"\nuser_name = "n"\n'
                '[server]\naddress = "192.0.2.10"\n[scan]\nrotate = 4\nblank_page = false\n'
                '[[profile]]\nname = "A"\nfolder_path = "f"\nuser = "u"\npassword_ref = "r"\n'
                'paper_handling = "both"\nfile_format = "pdf"\n')
        self.assertEqual(spec.scan_settings(self.load(text, ".toml")),
                         {"A": {"rotate": 4, "blank_page": False, "paper_handling": "both",
                                "file_format": 2}})

    def test_bad_scan_settings(self):
        bad_values = {
            "rotate": (-1, True, False, "4", 4.0, None, [4]),
            "paper_handling": ("duplex", "", "Both", True, 1, None, ["both"]),
            "blank_page": (0, 1, "false", "", None, [False]),
            "file_format": (1, 2, "PDF", "tiff", None, True, ["pdf"]),
        }
        for key, values in bad_values.items():
            for bad in values:
                for text in (self.data({key: bad}), self.data(scan={key: bad})):
                    with self.subTest(key=key, bad=bad), \
                            self.assertRaisesRegex(spec.SpecError, key):
                        self.load(text)
        with self.assertRaises(spec.SpecError):
            self.load(self.data(scan=4))


if __name__ == "__main__":
    unittest.main()
