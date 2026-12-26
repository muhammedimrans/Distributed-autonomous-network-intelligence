"""Counts what leaves this machine outside the tunnel. Usage: leaks.py GUARD_IP; stops on SIGTERM and prints."""
import collections, signal, socket, sys

s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(3))
s.settimeout(0.2)
seen, stop = collections.Counter(), []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
while not stop:
    try:
        packet, address = s.recvfrom(100)
    except TimeoutError:
        continue
    if address[2] != socket.PACKET_OUTGOING or address[0] in ("lo", "zp0") or packet[0] >> 4 != 4:
        continue
    to = socket.inet_ntoa(packet[16:20])
    if to != sys.argv[1]:
        seen[{1: "ping", 6: "tcp", 17: "udp"}.get(packet[9], "other") + " to " + to] += 1
print("outside the tunnel:", ", ".join(f"{n} x {what}" for what, n in seen.items()) or "nothing")
