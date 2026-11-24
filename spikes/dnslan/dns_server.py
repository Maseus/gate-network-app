"""Tiny DNS server for the spike: answers every A query with one fixed address.

The address is unique per fake tunnel, so the answer proves which server a
lookup actually reached. Serves UDP and TCP on the given address, port 53.

    python3 -I dns_server.py <listen-ip> <answer-ip>
"""
import socket
import struct
import sys
import threading

LISTEN, ANSWER = sys.argv[1], sys.argv[2]


def reply(query: bytes) -> bytes:
    qid, _flags, qd = struct.unpack(">HHH", query[:6])
    end = 12
    while query[end] != 0:  # walk the QNAME labels
        end += query[end] + 1
    question = query[12 : end + 5]  # name, zero byte, QTYPE, QCLASS
    qtype = struct.unpack(">H", query[end + 1 : end + 3])[0]
    answers = b""
    if qtype == 1:  # A
        answers = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ANSWER)
    header = struct.pack(">HHHHHH", qid, 0x8180, qd, 1 if answers else 0, 0, 0)
    return header + question + answers


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((LISTEN, 53))
    while True:
        data, peer = s.recvfrom(512)
        try:
            s.sendto(reply(data), peer)
        except (IndexError, struct.error):
            pass


def tcp_client(c: socket.socket):
    with c:
        try:
            n = struct.unpack(">H", c.recv(2))[0]
            out = reply(c.recv(n))
            c.sendall(struct.pack(">H", len(out)) + out)
        except (IndexError, struct.error, OSError):
            pass


def tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((LISTEN, 53))
    s.listen()
    while True:
        c, _ = s.accept()
        threading.Thread(target=tcp_client, args=(c,), daemon=True).start()


threading.Thread(target=udp, daemon=True).start()
tcp()
