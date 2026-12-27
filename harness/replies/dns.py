#!/usr/bin/env python3
"""The replies harness's DNS: one sender domain with an SPF and a DMARC record, and no other
name at all. It answers inside the server's own network namespace, so nothing the server under
test looks up leaves this machine. Standard library only."""

import socket
import struct

TXT = {
    "partner.example.com": "v=spf1 +all",
    "_dmarc.partner.example.com": "v=DMARC1; p=none",
}


def answer(query):
    labels, at = [], 12
    while query[at]:
        labels.append(query[at + 1:at + 1 + query[at]].decode("latin-1").lower())
        at += 1 + query[at]
    question = query[12:at + 5]
    qtype = struct.unpack("!H", query[at + 1:at + 3])[0]
    name = ".".join(labels)
    record = TXT.get(name) if qtype == 16 else None
    # Authoritative, recursion available; NXDOMAIN for a name with no record of any type.
    flags = 0x8580 if name in TXT else 0x8583
    reply = query[:2] + struct.pack("!HHHHH", flags, 1, 1 if record else 0, 0, 0) + question
    if record:
        data = bytes([len(record)]) + record.encode()
        reply += b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(data)) + data
    return reply


if __name__ == "__main__":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 53))
    while True:
        packet, peer = s.recvfrom(4096)
        s.sendto(answer(packet), peer)
