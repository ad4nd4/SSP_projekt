"""Raw IPv4/TCP packet crafting on stdlib sockets. Needs CAP_NET_RAW (root)."""
import random
import socket
import struct
import time

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
_FLAGS = {"F": FIN, "S": SYN, "R": RST, "P": PSH, "A": ACK, "U": URG}


def parse_flags(s):
    v = 0
    for ch in s.upper():
        v |= _FLAGS[ch]
    return v


def flags_str(v):
    return "".join(ch for ch, bit in _FLAGS.items() if v & bit) or "."


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def tcp_segment(src, dst, sport, dport, flags, seq=0, ack=0, window=64240, payload=b""):
    offset = 5 << 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, offset, flags, window, 0, 0)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src), socket.inet_aton(dst), 0,
                         socket.IPPROTO_TCP, len(hdr) + len(payload))
    csum = checksum(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", csum) + hdr[18:] + payload


def ip_packet(src, dst, l4, proto=socket.IPPROTO_TCP, ttl=64, ident=None):
    ident = random.randint(0, 0xFFFF) if ident is None else ident
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), ident, 0, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]
    return hdr + l4


def tcp_packet(src, dst, sport, dport, flags, seq=None, ack=0, payload=b""):
    seq = random.randint(0, 0xFFFFFFFF) if seq is None else seq
    return ip_packet(src, dst, tcp_segment(src, dst, sport, dport, flags, seq, ack, payload=payload))


def raw_socket():
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    return s


def random_ip(prefix="10.0.0.", exclude=()):
    while True:
        ip = prefix + str(random.randint(2, 254))
        if ip not in exclude:
            return ip


class RateLimiter:
    def __init__(self, pps):
        self.interval = 1.0 / pps if pps > 0 else 0.0
        self.next = time.monotonic()

    def wait(self):
        if not self.interval:
            return
        self.next += self.interval
        delay = self.next - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        elif delay < -1.0:
            self.next = time.monotonic()


def send_loop(make_packet, dst, pps, duration, count, report=True):
    """Send make_packet(i) until duration [s] or count packets is reached."""
    s = raw_socket()
    rl = RateLimiter(pps)
    start = time.monotonic()
    sent = errors = 0
    try:
        while True:
            if count and sent >= count:
                break
            if duration and time.monotonic() - start >= duration:
                break
            try:
                s.sendto(make_packet(sent), (dst, 0))
                sent += 1
            except OSError:
                errors += 1
            rl.wait()
    except KeyboardInterrupt:
        pass
    elapsed = time.monotonic() - start
    if report:
        print("sent=%d errors=%d time=%.1fs rate=%.0f pps"
              % (sent, errors, elapsed, sent / elapsed if elapsed else 0))
    return {"sent": sent, "errors": errors, "elapsed": round(elapsed, 3)}
