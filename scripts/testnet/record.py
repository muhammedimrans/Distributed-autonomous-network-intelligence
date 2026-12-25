"""Plays the observer of one line: writes how many bytes passed in every tenth of a second, by direction, to the
serial console, once a minute. Needed by scripts/lab/attack.py (see collect.py).
Usage: record.py LABEL only|except IP[,IP...]"""
import base64, collections, os, socket, struct, sys, time, zlib

label, mode, ips = sys.argv[1], sys.argv[2] == "only", set(sys.argv[3].split(","))
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
s.settimeout(0.2)
console = os.open("/dev/ttyS0", os.O_WRONLY | os.O_NOCTTY)
seen, minute = collections.defaultdict(collections.Counter), int(time.time() / 60)


def flush():
    for way, count in list(seen.items()):
        part = [count.pop(t, 0) for t in range(minute * 600, minute * 600 + 600)]
        if any(part):
            data = base64.b64encode(zlib.compress(struct.pack("<600I", *part), 9)).decode()
            os.write(console, f"\nZPREC {label} {way} {minute * 600} {data} END\n".encode())


while True:
    if int(time.time() / 60) > minute:
        flush()
        minute = int(time.time() / 60)
    try:
        packet, address = s.recvfrom(64)
    except TimeoutError:
        continue
    if packet[0] >> 4 != 4 or address[0] in ("lo", "zp0"):
        continue
    out = address[2] == socket.PACKET_OUTGOING
    if (socket.inet_ntoa(packet[16:20] if out else packet[12:16]) in ips) == mode:
        seen["to" if out else "from"][int(time.time() * 10)] += struct.unpack("!H", packet[2:4])[0]
