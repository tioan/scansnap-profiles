"""ssNR wire protocol: framing, control channel (TCP 53219) and discovery (UDP 52217).

Layouts and status values are in PROTOCOL.md ("Frame", "Commands", "Discovery").
Framing, commands and the pairing sequence follow elte0/scansnack (MIT), which
documented them for the iX1500; they hold unchanged on the iX1600.

Pure encode/decode functions are separate from the socket code so the tests can
check them byte by byte. Addresses go through getaddrinfo, so a scanner name,
an IPv4 or an IPv6 address all work; only the 0x11 body has an IPv4-only field,
which stays 0 when the host talks IPv6.
"""

import contextlib
import datetime as dt
import hashlib
import ipaddress
import json
import socket
import struct
from dataclasses import dataclass

MAGIC = b"ssNR"
CONTROL_PORT = 53219
DISCOVERY_PORT = 52217
HOST_PORT = 55265  # UDP port the scanner notifies; nothing listens there, it is only reported
CLIENT_HEADER_LEN = 32
SERVER_HEADER_LEN = 16
MAX_FRAME = 1 << 22

CMD_REGISTER = 0x11
CMD_12 = 0x12
CMD_DEVICE_NAME = 0x13
CMD_STATE = 0x30
CMD_JSON = 0x41

SUB_GET = 0x0100
SUB_SET = 0x0110
SUB_ANNOUNCE = 0x0210

FLAG_PAIR = 5
FLAG_CONNECT = 0

STATUS_OK = 0
STATUS_WRONG_STATE = 0xFFFFFFFE
STATUS_STILL_PAIRING = 0xFFFFFFFC
STATUS_NOT_SELECTED = 0xFFFFFFF9
STATUS_REJECTED = 0xFFFFFFFF
STATUS_TEXT = {
    STATUS_WRONG_STATE: "wrong state",
    STATUS_STILL_PAIRING: "scanner still in pairing state",
    STATUS_NOT_SELECTED: "this host is not selected on the panel",
    STATUS_REJECTED: "rejected (user list order, select, or a user name over 30 characters)",
}

MAX_USER_NAME = 30


class ProtocolError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def is_error(status):
    """0x11 answers 0x01000000 on success; the failures seen are all 0xffffffxx."""
    return status is not None and status >= 0xFFFFFF00


def status_text(status):
    if status in STATUS_TEXT:
        text = STATUS_TEXT[status]
    elif 0x0101 <= status >> 16 <= 0x01FF:
        # 0x0101xxxx, 0x0106xxxx: the scanner's own login to the share failed.
        text = "the scanner could not log in to the network folder (address, path, user or password)"
    else:
        text = "unknown"
    return f"{status:#010x} ({text})"


# ---- identity ---------------------------------------------------------------


def mac_for(host_id):
    """A stable, locally administered unicast MAC derived from the host_id."""
    b = bytearray(hashlib.sha256(bytes.fromhex(host_id)).digest()[:6])
    b[0] = (b[0] | 0x02) & 0xFE
    return bytes(b)


@dataclass(frozen=True)
class WireIdentity:
    host_id: str  # 16 hex
    user_id: str = ""  # 32 hex, sent as current_user_id in 0x0210
    host_port: int = HOST_PORT

    @property
    def mac(self):
        return mac_for(self.host_id) if self.host_id else b"\x02\0\0\0\0\0"


# ---- encode / decode --------------------------------------------------------


def client_frame(command, mac, body=b"", extra=0):
    if len(mac) != 6:
        raise ValueError("mac must be 6 bytes")
    return struct.pack(">I4sII6sHII", CLIENT_HEADER_LEN + len(body), MAGIC, command, 0, mac, 0,
                       extra, 0) + body


def server_frame(body=b"", status=0):
    """A scanner frame; used by the tests' fake scanner."""
    return struct.pack(">I4sII", SERVER_HEADER_LEN + len(body), MAGIC, 0, status) + body


def frame_status(frame):
    return struct.unpack_from(">I", frame, 12)[0]


def register_body(host_id, host_ip, host_port=HOST_PORT, flag=FLAG_PAIR, now=None):
    now = now or dt.datetime.now().astimezone()
    off = now.utcoffset()
    bias = -int(off.total_seconds()) if off else 0
    try:
        addr = ipaddress.ip_address(host_ip or "0.0.0.0")
        packed = addr.packed if addr.version == 4 else bytes(4)
    except ValueError:
        packed = bytes(4)
    body = bytearray(352)
    struct.pack_into(">4sII4sHH", body, 0, b"\x01\x00\x1e\x00", flag, 0, packed, 0, host_port)
    struct.pack_into(">HBBBBBB8si", body, 68, now.year, now.month, now.day, now.hour, now.minute,
                     now.second, 0, bytes.fromhex(host_id), bias)
    return bytes(body)


def encode_json(payload):
    return json.dumps(payload, indent=2, separators=(",", " : "), ensure_ascii=False).encode()


def json_body(sub, payload=None):
    raw = b"" if payload is None else encode_json(payload)
    rest = struct.pack(">H", sub) + bytes(10) + struct.pack("<I", len(raw)) + raw
    return struct.pack(">I", len(rest)) + rest


def parse_json_body(body):
    """(sub, payload) of a 0x41 body as json_body builds it; the fake scanner uses it."""
    if len(body) < 20:
        raise ProtocolError(f"short 0x41 body ({len(body)} bytes)")
    sub = struct.unpack_from(">H", body, 4)[0]
    n = struct.unpack_from("<I", body, 16)[0]
    raw = body[20:20 + n]
    return sub, (json.loads(raw.rstrip(b"\0")) if raw else None)


def parse_json_reply(frame):
    """(sub, payload_or_None, status) of a 0x41 reply.

    payload is the decoded JSON; without JSON the reply is an acknowledgement and
    status is its u32 at offset 24. A frame too short for that is an error frame
    with the status at offset 12.
    """
    if len(frame) < 28:
        return None, None, frame_status(frame) if len(frame) >= 16 else STATUS_REJECTED
    sub = struct.unpack_from(">H", frame, 20)[0]
    if len(frame) >= 36:
        n = struct.unpack_from("<I", frame, 32)[0]
        raw = frame[36:36 + n].rstrip(b"\0")
        if raw.lstrip().startswith((b"{", b"[")):
            try:
                return sub, json.loads(raw), STATUS_OK
            except ValueError as e:
                raise ProtocolError(f"bad JSON in reply to {sub:#06x}: {e}") from e
    return sub, None, struct.unpack_from(">I", frame, 24)[0]


def json_reply(sub, payload=None, status=0):
    """A scanner 0x41 reply; used by the tests' fake scanner."""
    if payload is None:
        body = struct.pack(">I", 20) + struct.pack(">H", sub) + bytes(2) + struct.pack(">I", status) \
            + bytes(4) + struct.pack("<I", 0)
        return server_frame(body)
    return server_frame(json_body(sub, payload))


# ---- sockets ----------------------------------------------------------------


def split_address(target, default_port=CONTROL_PORT):
    """`host`, `host:port`, `[v6]` or `[v6]:port`; a bare IPv6 address is taken whole."""
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if target.count(":") == 1:
        host, port = target.split(":")
        return host, int(port)
    return target, default_port


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(n - len(buf), 1 << 20))
        if not chunk:
            raise ProtocolError(f"connection closed after {len(buf)}/{n} bytes")
        buf += chunk
    return bytes(buf)


def read_frame(sock):
    head = recv_exact(sock, 8)
    length, magic = struct.unpack(">I4s", head)
    if magic != MAGIC:
        raise ProtocolError(f"bad magic {magic!r}")
    if not SERVER_HEADER_LEN <= length <= MAX_FRAME:
        raise ProtocolError(f"bad frame length {length}")
    return head + recv_exact(sock, length - 8)


class Control:
    """The control channel; one TCP connection per command."""

    def __init__(self, address, identity, port=CONTROL_PORT, timeout=10.0):
        self.address, self.port, self.identity, self.timeout = address, port, identity, timeout
        self.local_ip = ""

    def _call(self, command, body=b"", extra=0, timeout=None):
        try:
            with socket.create_connection((self.address, self.port),
                                          timeout=timeout or self.timeout) as s:
                self.local_ip = s.getsockname()[0]
                greeting = read_frame(s)
                if len(greeting) != SERVER_HEADER_LEN:
                    raise ProtocolError(f"unexpected greeting of {len(greeting)} bytes")
                s.sendall(client_frame(command, self.identity.mac, body, extra))
                return read_frame(s)
        except OSError as e:
            raise ProtocolError(f"{self.address}:{self.port}: {e}") from e

    def device_name(self):
        frame = self._call(CMD_DEVICE_NAME)
        return frame[16:80].split(b"\0", 1)[0].decode("ascii", "replace")

    def state(self):
        frame = self._call(CMD_STATE)
        return struct.unpack_from(">I", frame, 16)[0] if len(frame) >= 20 else None

    def cmd12(self):
        # Meaning unknown; sent as ScanSnap Home does. It does not always answer.
        try:
            self._call(CMD_12, extra=1, timeout=2.0)
        except ProtocolError:
            pass

    def register(self, flag):
        if not self.local_ip:
            self.device_name()
        body = register_body(self.identity.host_id, self.local_ip, self.identity.host_port, flag)
        return frame_status(self._call(CMD_REGISTER, body))

    def json_call(self, sub, payload=None):
        rsub, doc, status = parse_json_reply(self._call(CMD_JSON, json_body(sub, payload)))
        if status:
            raise ProtocolError(f"sub-command {sub:#06x}: {status_text(status)}", status)
        if rsub != sub:
            raise ProtocolError(f"sub-command mismatch {rsub:#06x} != {sub:#06x}")
        return doc

    def get(self):
        doc = self.json_call(SUB_GET)
        if not isinstance(doc, dict):
            raise ProtocolError("0x0100 returned no JSON object")
        return doc

    def set(self, state):
        self.json_call(SUB_SET, state)

    def announce(self):
        self.json_call(SUB_ANNOUNCE, {
            "host_address": self.local_ip,
            "function_level": 2,
            "current_user_id": self.identity.user_id,
            "host_port": self.identity.host_port,
            "version": 1,
        })

    @contextlib.contextmanager
    def pairing(self, result):
        """Enter the pairing state; always leave it, also after an error.

        result["leave_status"] gets the status of the final 0x11 (flag 0):
        STATUS_NOT_SELECTED is expected until the host is picked on the panel.
        """
        self.state()
        self.cmd12()
        status = self.register(FLAG_PAIR)
        try:
            if is_error(status):
                raise ProtocolError(f"enter pairing: {status_text(status)}", status)
            yield
        finally:
            self.state()
            self.cmd12()
            result["leave_status"] = self.register(FLAG_CONNECT)


# ---- discovery (UDP 52217) --------------------------------------------------


def probe_frame(host_ip, mac, reply_port, seq=0):
    try:
        packed = ipaddress.IPv4Address(host_ip).packed
    except ValueError:
        packed = bytes(4)
    return struct.pack(">4sI4s6sIHH6s", MAGIC, seq, packed, mac, 0, reply_port, 0x0100, bytes(6))


def parse_probe_reply(data):
    if len(data) < 144 or data[:4] != MAGIC:
        return None

    def text(a, b):
        return data[a:b].split(b"\0", 1)[0].decode("ascii", "replace").strip()

    return {
        "ip": str(ipaddress.IPv4Address(data[16:20])),
        "scan_port": struct.unpack_from(">I", data, 20)[0],
        "control_port": struct.unpack_from(">I", data, 24)[0],
        "mac": data[28:34].hex(":"),
        "name": text(40, 104),
        "model": text(104, 120),
        "paired_host_id": data[124:132].hex(),
        "serial": text(132, 144),
    }


def discover(broadcast="255.255.255.255", timeout=3.0, identity=None):
    """Broadcast a probe and collect replies. IPv4 only: the scanner has no IPv6 discovery.

    A scanner that holds a session with another host does not answer (PROTOCOL.md).
    """
    identity = identity or WireIdentity("")
    found = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind(("", 0))
        s.settimeout(timeout)
        port = s.getsockname()[1]
        s.sendto(probe_frame("0.0.0.0", identity.mac, port), (broadcast, DISCOVERY_PORT))
        try:
            while True:
                data, _ = s.recvfrom(2048)
                r = parse_probe_reply(data)
                if r:
                    found[r["ip"]] = r
        except (TimeoutError, socket.timeout):
            pass
    return list(found.values())
