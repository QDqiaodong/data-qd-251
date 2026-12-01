"""Local runnable example: full AXFR install, IXFR catch-up, AXFR fallback.

A loopback TCP primary first serves the complete zone (AXFR), then answers
an incremental catch-up (IXFR), and finally demonstrates how an IXFR
request that the primary cannot satisfy is answered with a full AXFR-style
sequence that the operator can load with ``refresh()``.  Downstream
eligibility is shown both with serial-only selection and with strict
baseline-SOA matching (``match_base=True``).

Run it directly:  python3 demo_incremental.py
Standard library only, loopback, no sleeps and no public network.
"""
import socket
import struct
import threading

from dns_cache import (
    DNSCache, SecondaryZone, _encode_name, _read_rr,
    _TYPE_A, _TYPE_NS, _TYPE_SOA, _TYPE_IXFR, _TYPE_AXFR, _CLASS_IN,
)

ORIGIN = b"lab.test"


def soa_rdata(serial):
    return (_encode_name(b"ns1." + ORIGIN) + _encode_name(b"hm." + ORIGIN)
            + struct.pack("!IIIII", serial, 3600, 900, 3600, 60))


def rr(owner, rtype, ttl, rdata):
    return (_encode_name(owner)
            + struct.pack("!HHIH", rtype, _CLASS_IN, ttl, len(rdata)) + rdata)


def name_rr(owner, rtype, ttl, target):
    return rr(owner, rtype, ttl, _encode_name(target))


def soa(serial):
    return rr(ORIGIN, _TYPE_SOA, 300, soa_rdata(serial))


def frame(txid, qtype, records, with_question=True):
    qd = 1 if with_question else 0
    msg = struct.pack("!HHHHHH", txid, 0x8400, qd, len(records), 0, 0)
    if with_question:
        msg += _encode_name(ORIGIN) + struct.pack("!HH", qtype, _CLASS_IN)
    return msg + b"".join(records)


class Primary:
    """One-connection-per-request scripted primary on 127.0.0.1."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.address = self.sock.getsockname()
        self.request_log = []
        self._scripts = []
        self._lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def script(self, messages):
        with self._lock:
            self._scripts.append(messages)

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,),
                             daemon=True).start()

    def _serve(self, conn):
        try:
            prefix = b""
            while len(prefix) < 2:
                prefix += conn.recv(2 - len(prefix))
            (length,) = struct.unpack("!H", prefix)
            request = b""
            while len(request) < length:
                request += conn.recv(length - len(request))
            self.request_log.append(request)
            txid = struct.unpack("!H", request[:2])[0]
            with self._lock:
                messages = self._scripts.pop(0)
            for message in messages:
                conn.sendall(struct.pack("!H", len(message)) + message)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self):
        self.sock.close()


def query(txid, name):
    return (struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
            + _encode_name(name) + struct.pack("!HH", _TYPE_A, _CLASS_IN))


def ixfr_query(txid, serial, minimum=60):
    rdata = (_encode_name(b"ns1." + ORIGIN) + _encode_name(b"hm." + ORIGIN)
             + struct.pack("!IIIII", serial, 3600, 900, 3600, minimum))
    return (struct.pack("!HHHHHH", txid, 0, 1, 0, 1, 0)
            + _encode_name(ORIGIN)
            + struct.pack("!HH", _TYPE_IXFR, _CLASS_IN)
            + rr(ORIGIN, _TYPE_SOA, 300, rdata))


def main():
    clock_value = [0.0]
    clock = lambda: clock_value[0]
    primary = Primary()
    zone = SecondaryZone(ORIGIN.decode(), primary.address, clock=clock)
    cache = DNSCache(("127.0.0.1", 1), clock=clock, secondary=zone)

    # 1) First install is always a full AXFR.
    full = [
        soa(10),
        name_rr(ORIGIN, _TYPE_NS, 3600, b"ns1." + ORIGIN),
        rr(b"a.lab.test", _TYPE_A, 90, b"\x0a\x00\x00\x01"),
    ]
    txid = 0x4242
    primary.script([frame(txid, _TYPE_AXFR, full),
                    frame(txid, _TYPE_AXFR, [soa(10)], with_question=False)])
    print("full install serial:        ", zone.refresh())

    # 2) Incremental catch-up 10 -> 11: a TTL change on a.lab.test.
    old_soa, new_soa = soa(10), soa(11)
    a90 = rr(b"a.lab.test", _TYPE_A, 90, b"\x0a\x00\x00\x01")
    a40 = rr(b"a.lab.test", _TYPE_A, 40, b"\x0a\x00\x00\x01")
    txid = 0x4243
    primary.script([frame(txid, _TYPE_IXFR,
                          [new_soa, old_soa, a90, new_soa, a40, new_soa])])
    print("incremental catch-up serial:", zone.refresh_incremental())

    # Applications keep querying through the ordinary DNSCache entry point.
    answer = cache.resolve(query(1, b"a.lab.test"))
    from dns_cache import _questions_end
    pos, _, _, _ = _questions_end(answer)
    _, record = _read_rr(answer, pos)
    print("a.lab.test authoritative TTL:", record.ttl)

    # 3) Downstream holding serial 10 receives the increment.  With a matching
    # baseline SOA, match_base=True still chooses the incremental answer.
    downstream = list(zone.open_transfer(ixfr_query(9, 10), match_base=True))
    print("strict-match downstream frames:", len(downstream))

    # 4) Same serial but a changed SOA MINIMUM: strict mode falls back to the
    # full current zone, while the default serial-only call stays incremental.
    def answer_rrs(messages):
        return sum(struct.unpack_from("!H", message, 6)[0]
                   for message in messages)

    strict_full = list(
        zone.open_transfer(ixfr_query(10, 10, minimum=99), match_base=True))
    default_ixfr = list(zone.open_transfer(ixfr_query(11, 10, minimum=99)))
    print("strict mismatch -> full-zone answer RRs:",
          answer_rrs(strict_full))
    print("serial-only default -> IXFR answer RRs: ",
          answer_rrs(default_ixfr))

    # 5) If the primary ever answers an IXFR request with an AXFR-shaped
    # sequence, refresh_incremental() reports ValueError; the operator then
    # loads that full answer through refresh() instead.  Here the mirror is
    # already current, so only the contract is demonstrated.
    txid = 0x4244
    primary.script([frame(txid, _TYPE_IXFR, [new_soa, a40])])  # no leading step
    try:
        zone.refresh_incremental()
    except ValueError as exc:
        print("AXFR-style IXFR answer rejected:", exc)
        print("operator action: call refresh() with the full zone")

    def request_kind(q):
        from dns_cache import _questions_end
        _, _, qtype, _ = _questions_end(q)
        return "AXFR" if qtype == _TYPE_AXFR else "IXFR"

    print("requests seen by primary:",
          [request_kind(q) for q in primary.request_log])
    primary.close()


if __name__ == "__main__":
    main()
