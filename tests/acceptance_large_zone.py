"""Large-zone acceptance: two ~65536-record mirrors under a 40 MiB RSS budget.

The AXFR primary runs in a separate process so its memory never counts
against the product process.  The product process measures its own peak
RSS with resource.getrusage(RUSAGE_SELF).ru_maxrss from the empty-cache
baseline through two successive full-zone loads, and spot-checks records
at the head and tail of each new image.
"""
import ctypes
import gc
import multiprocessing as mp
import os
import resource
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dns_cache import (  # noqa: E402
    DNSCache, SecondaryZone, _encode_name, _TYPE_NS, _TYPE_SOA,
    _TYPE_AXFR, _TYPE_TXT, _CLASS_IN,
)

ORIGIN = b"big.lab.test"
RECORD_COUNT = 65536           # exactly at the per-transfer record cap
LIMIT_BUDGET = 40 * 1024      # 40 MiB peak RSS increase (ru_maxrss is KiB)


def soa_rdata(serial):
    return (_encode_name(b"ns1." + ORIGIN) + _encode_name(b"hm." + ORIGIN)
            + struct.pack("!IIIII", serial, 3600, 900, 3600, 60))


def rr(owner, rtype, ttl, rdata):
    return (_encode_name(owner)
            + struct.pack("!HHIH", rtype, _CLASS_IN, ttl, len(rdata)) + rdata)


def name_rr(owner, rtype, ttl, target):
    return rr(owner, rtype, ttl, _encode_name(target))


def build_zone(serial):
    soa = rr(ORIGIN, _TYPE_SOA, 300, soa_rdata(serial))
    apex_ns = name_rr(ORIGIN, _TYPE_NS, 300, b"ns1." + ORIGIN)
    records = [soa, apex_ns]
    # Distinct TXT owners so dedup keeps every record; tiny RDATA keeps
    # each zone near (but under) 8 MiB of decompressed wire data.
    for i in range(RECORD_COUNT - 2):
        records.append(rr(b"r%05d.%s" % (i, ORIGIN), _TYPE_TXT, 60, b"\x01x"))
    return records, soa


def frame(txid, records, with_question=True):
    qd = 1 if with_question else 0
    msg = struct.pack("!HHHHHH", txid, 0x8400, qd, len(records), 0, 0)
    if with_question:
        msg += _encode_name(ORIGIN) + struct.pack("!HH", _TYPE_AXFR, _CLASS_IN)
    return msg + b"".join(records)


def primary_main(port_pipe, serial_queue, ready, stop):
    """Independent fixture process: serve one AXFR connection per request."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(4)
    port_pipe.send(sock.getsockname()[1])
    port_pipe.close()
    ready.set()
    sock.settimeout(0.2)
    while not stop.is_set():
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            return
        try:
            prefix = b""
            while len(prefix) < 2:
                chunk = conn.recv(2 - len(prefix))
                if not chunk:
                    break
                prefix += chunk
            else:
                (length,) = struct.unpack("!H", prefix)
                query = b""
                while len(query) < length:
                    query += conn.recv(length - len(query))
                txid = struct.unpack("!H", query[:2])[0]
                serial = serial_queue.get()
                records, soa = build_zone(serial)
                # Each RR is ~33 bytes; keep every length-prefixed frame
                # under the 65535-byte TCP limit (and AN under 65536).
                chunk = 1800
                first = True
                for start in range(0, len(records), chunk):
                    msg = frame(txid, records[start:start + chunk],
                                with_question=first)
                    first = False
                    conn.sendall(struct.pack("!H", len(msg)) + msg)
                closing = frame(txid, [soa], with_question=False)
                conn.sendall(struct.pack("!H", len(closing)) + closing)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
    sock.close()


def current_rss_kib():
    with open("/proc/self/statm") as f:
        return int(f.read().split()[1]) * (resource.getpagesize() // 1024)


def product_main(primary_port, serial_queue, result_pipe):
    primary = ("127.0.0.1", primary_port)

    class Clock:
        def __call__(self):
            return 0.0

    zone = SecondaryZone(ORIGIN.decode(), primary, clock=Clock(), timeout=10.0)
    cache = DNSCache(("127.0.0.1", 1), clock=Clock(), secondary=zone)
    gc.collect()
    ctypes.CDLL("libc.so.6").malloc_trim(0)
    baseline = current_rss_kib()

    serial_queue.put(1)
    serial_one = zone.refresh()
    after_one = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    _spot_check(cache, ORIGIN)

    serial_queue.put(2)
    serial_two = zone.refresh()
    after_two = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    _spot_check(cache, ORIGIN)

    result_pipe.send({
        "serials": (serial_one, serial_two),
        "baseline_kib": baseline,
        "after_one_kib": after_one,
        "after_two_kib": after_two,
        "increase_kib": after_two - baseline,
    })
    result_pipe.close()
    zone.close()


def _spot_check(cache, origin):
    def q(name):
        packet = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0)
        packet += _encode_name(name) + struct.pack("!HH", _TYPE_TXT, _CLASS_IN)
        return packet

    head = b"r00000." + ORIGIN
    tail = b"r%05d.%s" % (RECORD_COUNT - 3, ORIGIN)
    for name in (head, tail):
        msg = cache.resolve(q(name))
        an = struct.unpack_from("!H", msg, 6)[0]
        assert an == 1, (name, an)


def main():
    ctx = mp.get_context("spawn")
    port_recv, port_send = ctx.Pipe(duplex=False)
    result_recv, result_send = ctx.Pipe(duplex=False)
    serial_queue = ctx.Queue()
    ready = ctx.Event()
    stop = ctx.Event()
    server = ctx.Process(target=primary_main,
                         args=(port_send, serial_queue, ready, stop))
    server.start()
    port_send.close()
    ready.wait(5)
    primary_port = port_recv.recv()
    port_recv.close()
    product = ctx.Process(target=product_main,
                          args=(primary_port, serial_queue, result_send))
    product.start()
    result_send.close()
    product.join(90)
    stop.set()
    server.join(5)
    if product.exitcode != 0:
        print("PRODUCT PROCESS FAILED, exit", product.exitcode)
        sys.exit(1)
    result = result_recv.recv()
    result_recv.close()
    print("serials:", result["serials"])
    print("baseline RSS: %.1f MiB" % (result["baseline_kib"] / 1024))
    print("after first:  %.1f MiB" % (result["after_one_kib"] / 1024))
    print("after second: %.1f MiB" % (result["after_two_kib"] / 1024))
    print("peak increase: %.1f MiB (budget 40 MiB)"
          % (result["increase_kib"] / 1024))
    assert result["serials"] == (1, 2), result["serials"]
    assert result["increase_kib"] <= LIMIT_BUDGET, result
    print("OK")


if __name__ == "__main__":
    main()
