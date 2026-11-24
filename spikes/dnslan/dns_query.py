"""Sends one A query and prints the first answer's address, or why there is none.

    python3 -I dns_query.py <server> [udp|tcp] [name]

Prints an IPv4 address, "noanswer", "timeout" or "error:<reason>". Exits 0 only
when an address came back.
"""
import random
import socket
import struct
import sys

server = sys.argv[1]
proto = sys.argv[2] if len(sys.argv) > 2 else "udp"
name = sys.argv[3] if len(sys.argv) > 3 else "gate-spike.example"
family = socket.AF_INET6 if ":" in server else socket.AF_INET

qid = random.randrange(65536)
qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
query = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)

try:
    if proto == "tcp":
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((server, 53))
        s.sendall(struct.pack(">H", len(query)) + query)
        n = struct.unpack(">H", s.recv(2))[0]
        resp = s.recv(n)
    else:
        s = socket.socket(family, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(query, (server, 53))
        resp, _ = s.recvfrom(512)
except socket.timeout:
    print("timeout"); sys.exit(1)
except OSError as e:
    print(f"error:{e.strerror or e}"); sys.exit(1)

ancount = struct.unpack(">H", resp[6:8])[0]
if not ancount:
    print("noanswer"); sys.exit(1)
# Answer follows the echoed question; ours always ends with a 4-byte address.
print(socket.inet_ntoa(resp[-4:]))
