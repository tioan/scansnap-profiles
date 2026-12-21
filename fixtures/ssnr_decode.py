#!/usr/bin/env python3
"""Extract ssNR control-channel (TCP 53219) frames and embedded JSON from a classic pcap.

Usage: ssnr_json.py <file.pcap> [--dump DIR]
Prints one line per TCP segment payload direction change with the command byte, and a
structural summary of every JSON document (keys, profile names). With --dump, writes each
JSON document to DIR as NN-<dir>.json (mode 0600).
"""
import json, os, struct, sys

def packets(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        magic = struct.unpack("<I", hdr[:4])[0]
        endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        linktype = struct.unpack(endian + "I", hdr[20:24])[0]
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                return
            ts, tus, incl, _ = struct.unpack(endian + "IIII", ph)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield ts + tus / 1e6, linktype, data

def tcp_payload(linktype, data):
    if linktype == 1:  # Ethernet
        if struct.unpack(">H", data[12:14])[0] != 0x0800:
            return None
        ip = data[14:]
    elif linktype == 0:  # BSD loopback/null
        ip = data[4:]
    else:
        return None
    if ip[9] != 6:
        return None
    ihl = (ip[0] & 0x0F) * 4
    total = struct.unpack(">H", ip[2:4])[0]
    tcp = ip[ihl:total]
    if len(tcp) < 20:
        return None
    sport, dport, seq = struct.unpack(">HHI", tcp[:8])
    off = (tcp[12] >> 4) * 4
    src = ".".join(map(str, ip[12:16])); dst = ".".join(map(str, ip[16:20]))
    return src, sport, dst, dport, seq, tcp[off:]

def main():
    path = sys.argv[1]
    dump = sys.argv[sys.argv.index("--dump") + 1] if "--dump" in sys.argv else None
    port = 53219
    streams = {}  # (src,sport,dst,dport) -> {seq: payload}
    order = []
    for ts, lt, data in packets(path):
        r = tcp_payload(lt, data)
        if not r:
            continue
        src, sport, dst, dport, seq, pl = r
        if port not in (sport, dport) or not pl:
            continue
        key = (src, sport, dst, dport)
        if key not in streams:
            streams[key] = {}
            order.append((ts, key))
        streams[key].setdefault(seq, pl)
    n = 0
    for ts, key in sorted(order):
        segs = streams[key]
        buf = b"".join(segs[s] for s in sorted(segs))
        direction = "c2s" if key[3] == port else "s2c"
        # find embedded JSON
        cmd = buf[8] if len(buf) > 8 else None
        start = buf.find(b"{")
        summary = ""
        if start >= 0:
            try:
                doc = json.loads(buf[start:].decode("utf-8", "replace").rstrip("\x00"))
                n += 1
                keys = sorted(doc.keys()) if isinstance(doc, dict) else type(doc).__name__
                summary = f"json#{n} keys={keys}"
                if isinstance(doc, dict) and "profiles" in doc:
                    summary += " profiles=" + str([(p.get("prof_name"), p.get("user_name"), p.get("prof_type"), p.get("service_name")) for p in doc["profiles"]])
                if isinstance(doc, dict) and "conn_user" in doc:
                    summary += " users=" + str([u.get("name") for u in doc["conn_user"].get("users", [])])
                if dump:
                    os.makedirs(dump, mode=0o700, exist_ok=True)
                    p = os.path.join(dump, f"{n:02d}-{direction}.json")
                    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "w") as out:
                        json.dump(doc, out, indent=1, ensure_ascii=False)
            except Exception as e:
                summary = f"json? ({e.__class__.__name__})"
        print(f"{ts:.3f} {direction} sport={key[1]} len={len(buf)} head={buf[:12].hex()} {summary}")

if __name__ == "__main__":
    main()
