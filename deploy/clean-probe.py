#!/usr/bin/env python3
"""Compare authenticated DoH/DoT with ordinary DNS, without changing system DNS."""
import argparse
import http.client
import ipaddress
import json
import secrets
import socket
import ssl
import struct
import time

def query(name):
    ident = secrets.randbelow(65536)
    labels = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.rstrip(".").split("."))
    return struct.pack("!6H", ident, 0x100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 1, 1)

def exact(sock, n):
    result = b""
    while len(result) < n:
        chunk = sock.recv(n - len(result))
        if not chunk:
            raise EOFError("short DNS response")
        result += chunk
    return result

def probe(ip, host, name, mode):
    q = query(name)
    start = time.monotonic()
    if mode == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.connect((ip, 53))
            s.send(q)
            data = s.recv(65535)
    else:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, 853 if mode == "dot" else 443), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                if mode == "dot":
                    s.sendall(struct.pack("!H", len(q)) + q)
                    data = exact(s, struct.unpack("!H", exact(s, 2))[0])
                else:
                    # HTTP/2-only Unbound DoH is tested by curl in the installer.
                    raise ValueError("use dot or udp")
    if len(data) < 12 or data[:2] != q[:2]:
        raise ValueError("invalid DNS transaction")
    _, flags, _, answers, _, _ = struct.unpack("!6H", data[:12])
    if not flags & 0x8000:
        raise ValueError("not a response")
    return {"rcode": flags & 15, "answers": answers, "ad": bool(flags & 32),
            "ms": round((time.monotonic()-start)*1000)}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("host")
    p.add_argument("ip")
    p.add_argument("--compare", action="store_true")
    args = p.parse_args()
    ipaddress.IPv4Address(args.ip)
    rows = []
    for name in ("example.com", "youtube.com", "whatsapp.com", "dnssec-failed.org"):
        row = {"name": name}
        targets = [("dot", args.ip)]
        if args.compare:
            targets += [("udp", x) for x in ("1.1.1.1", "8.8.8.8", "9.9.9.9")]
        for mode, ip in targets:
            try:
                row[mode+":"+ip] = probe(ip, args.host, name, mode)
            except (OSError, ValueError, EOFError) as exc:
                row[mode+":"+ip] = {"error": str(exc)}
        rows.append(row)
    print(json.dumps(rows, indent=2))
    return int(any(row["dot:"+args.ip].get("rcode") != (2 if row["name"] == "dnssec-failed.org" else 0) for row in rows))

if __name__ == "__main__":
    raise SystemExit(main())
