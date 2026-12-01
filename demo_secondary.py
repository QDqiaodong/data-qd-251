"""Local runnable example: a SecondaryZone authoritative for lab.test.

A scripted AXFR primary on loopback TCP serves a full zone; the secondary
pulls it over AXFR and a DNSCache answers in-zone names locally while
out-of-zone names still use the forwarding path.  No public network.
"""
import socket
import struct
import threading

from dns_cache import (
    DNSCache, SecondaryZone, _encode_name,
    _TYPE_A, _TYPE_NS, _TYPE_SOA, _TYPE_AXFR, _TYPE_TXT, _CLASS_IN,
)

ORIGIN = b"lab.test"


def soa(serial, expire):
    return (_encode_name(b"ns1." + ORIGIN)
            + _encode_name(b"hostmaster." + ORIGIN)
            + struct.pack("!IIIII", serial, 3600, 900, expire, 60))


def rr(owner, rtype, ttl, rdata):
    return (_encode_name(owner)
            + struct.pack("!HHIH", rtype, _CLASS_IN, ttl, len(rdata)) + rdata)


def name_rr(owner, rtype, ttl, target):
    return rr(owner, rtype, ttl, _encode_name(target))


def frame(txid, records, question=True):
    qd = 1 if question else 0
    msg = struct.pack("!HHHHHH", txid, 0x8400, qd, len(records), 0, 0)
    if question:
        msg += _encode_name(ORIGIN) + struct.pack("!HH", _TYPE_AXFR, _CLASS_IN)
    return msg + b"".join(records)


def start_primary(records, closing_soa):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)

    def serve():
        conn, _ = sock.accept()
        prefix = b""
        while len(prefix) < 2:
            prefix += conn.recv(2 - len(prefix))
        (length,) = struct.unpack("!H", prefix)
        query = b""
        while len(query) < length:
            query += conn.recv(length - len(query))
        txid = struct.unpack("!H", query[:2])[0]
        first = frame(txid, records)
        second = frame(txid, [closing_soa], question=False)
        conn.sendall(struct.pack("!H", len(first)) + first)
        conn.sendall(struct.pack("!H", len(second)) + second)
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return sock


def query(txid, name, qtype=_TYPE_A):
    return (struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
            + _encode_name(name) + struct.pack("!HH", qtype, _CLASS_IN))


def main():
    opening = rr(ORIGIN, _TYPE_SOA, 300, soa(serial=42, expire=120))
    records = [
        opening,
        name_rr(ORIGIN, _TYPE_NS, 3600, b"ns1." + ORIGIN),
        rr(b"*.lab.test", _TYPE_A, 60, b"\x0a\x00\x01\x01"),
        rr(b"host.lab.test", _TYPE_TXT, 60, b"\x05hello"),
        name_rr(b"child.lab.test", _TYPE_NS, 3600, b"ns1.child.lab.test"),
        rr(b"ns1.child.lab.test", _TYPE_A, 3600, b"\x0a\x00\x09\x01"),
    ]
    primary = start_primary(records, opening)
    try:
        zone = SecondaryZone("lab.test", primary.getsockname())
        # 1. Refresh: one blocking AXFR pull; returns the active serial.
        serial = zone.refresh()
        print("refreshed serial:", serial)

        # A dummy forwarding address is fine: in-zone names never reach it.
        cache = DNSCache(("127.0.0.1", 1), secondary=zone)

        # 2. Authoritative wildcard answer, with the queried owner filled in.
        ans = cache.resolve(query(1, b"anything.lab.test"))
        rcode = ans[3] & 0x0F
        print("anything.lab.test -> rcode", rcode, "AA", bool(ans[2] & 0x04))

        # 3. A name inside a delegated sub-tree returns a referral (AA=0),
        #    even when the queried name is a glue owner itself.
        ans = cache.resolve(query(2, b"deep.child.lab.test"))
        print("deep.child.lab.test -> rcode", ans[3] & 0x0F,
              "AA", bool(ans[2] & 0x04))

        # 4. An unsynced/expired/closed secondary is SERVFAIL, never
        #    forwarded; close() releases the secondary's resources.
        zone.close()
        ans = cache.resolve(query(3, b"host.lab.test", _TYPE_TXT))
        print("after close, host.lab.test -> rcode", ans[3] & 0x0F,
              "(2 = SERVFAIL)")
    finally:
        primary.close()


if __name__ == "__main__":
    main()
