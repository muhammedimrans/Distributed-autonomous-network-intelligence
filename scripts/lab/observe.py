"""Records how many bytes pass a machine's link in every tenth of a second, by peer and direction.
Usage: observe.py SECONDS OUT.json  (inside the namespace of that machine)"""
import collections, json, socket, struct, sys, time

s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
s.settimeout(0.2)
end = time.time() + float(sys.argv[1])
seen = collections.defaultdict(collections.Counter)
while time.time() < end:
    try:
        packet, address = s.recvfrom(64)
    except TimeoutError:
        continue
    if packet[0] >> 4 != 4 or address[0] in ("lo", "zp0"):
        continue
    out = address[2] == socket.PACKET_OUTGOING
    peer = socket.inet_ntoa(packet[16:20] if out else packet[12:16])
    seen[f"{'to' if out else 'from'} {peer}"][int(time.time() * 10)] += struct.unpack("!H", packet[2:4])[0]
json.dump(seen, open(sys.argv[2], "w"))
