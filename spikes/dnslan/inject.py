"""Puts one forged UDP packet straight onto a link, bypassing the sender's routing.

Plays a malicious tunnel peer: sends a packet addressed to a loopback address
(127.x) across the tunnel, which the sending kernel would refuse to route.

    python3 -I inject.py <iface> <dst-mac> <src-ip> <dst-ip> <dst-port>
"""
import socket
import struct
import sys

iface, dst_mac, src, dst, port = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
payload = b"gate-spike-forged"


def checksum(b: bytes) -> int:
    s = sum(struct.unpack(f">{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


udp = struct.pack(">HHHH", 40000, port, 8 + len(payload), 0) + payload  # checksum 0 = none (IPv4)
ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
ip = ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((iface, 0))
src_mac = s.getsockname()[4]
s.send(bytes.fromhex(dst_mac.replace(":", "")) + src_mac + b"\x08\x00" + ip + udp)
