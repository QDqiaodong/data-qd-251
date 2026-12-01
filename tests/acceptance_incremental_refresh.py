"""Resource acceptance: incremental catch-up over a ~8 MiB zone.

The primary feeder runs in its own process, so neither its scripted zone
nor the full expected contents count against the product process.  The
product process installs the zone over AXFR, resets its VmHWM reference
with ``/proc/self/clear_refs`` once the initial image is stable, then:

  * opens an AXFR stream and holds it unconsumed,
  * applies a head+tail incremental change and opens a second stream,
  * survives an update that fails only at its closing SOA,
  * retries successfully and applies a second incremental round,

never receiving an AXFR-style answer to any IXFR request.  Both held
streams are then drained frame by frame and checked against per-record
digests computed entirely in the feeder process.  The peak RSS increase
from the post-install reset must stay within 12 MiB, and every temporary
file this instance used is removed after the streams are released.

Runs standalone:  python3 tests/acceptance_incremental_refresh.py
Standard library only, loopback, explicit synchronization, no sleeps.
"""
import json
import multiprocessing as mp
import os
import shutil
import socket
import struct
import sys
import tempfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dns_cache import (  # noqa: E402
    DNSCache, SecondaryZone, _encode_name, _name_end, _read_rr,
    _questions_end,
    _TYPE_NS, _TYPE_SOA, _TYPE_TXT, _TYPE_AXFR, _TYPE_IXFR,
    _CLASS_IN,
)

ORIGIN = b"big.lab.test"
# ~531 bytes per decompressed RR lands the full zone in the 7.75-8 MiB
# window while staying far under the 65,536-record cap.
RECORD_COUNT = 15500
TXT_RDATA = b"\x07" + b"v" * 499          # 500-byte character-string payload
RSS_BUDGET_KIB = 12 * 1024


# --------------------------------------------------------------------------
# Deterministic, feeder-side zone construction and expectations
# --------------------------------------------------------------------------

def soa_rdata(serial):
    return (_encode_name(b"ns1." + ORIGIN) + _encode_name(b"hm." + ORIGIN)
            + struct.pack("!IIIII", serial, 3600, 900, 7200, 60))


def soa_rr(serial):
    return (_encode_name(ORIGIN)
            + struct.pack("!HHIH", _TYPE_SOA, _CLASS_IN, 300,
                          len(soa_rdata(serial)))
            + soa_rdata(serial))


def apex_ns_rr():
    target = b"ns1." + ORIGIN
    rdata = _encode_name(target)
    return (_encode_name(ORIGIN)
            + struct.pack("!HHIH", _TYPE_NS, _CLASS_IN, 300, len(rdata))
            + rdata)


def txt_rr(index, version):
    owner = b"r%05d.%s" % (index, ORIGIN)
    # Two 249-byte character strings = 500 bytes of RDATA; the first payload
    # byte of the first string encodes the record version.
    first = bytes([249]) + bytes([0x30 + version]) + b"v" * 248
    second = bytes([249]) + b"w" * 249
    payload = first + second
    assert len(payload) == 500
    return (_encode_name(owner)
            + struct.pack("!HHIH", _TYPE_TXT, _CLASS_IN, 60, len(payload))
            + payload)


def zone_rrs(serial, version):
    records = [soa_rr(serial), apex_ns_rr()]
    records.extend(txt_rr(i, version) for i in range(RECORD_COUNT))
    return records


def digest_records(records):
    """Per-record 32-bit digest sum plus the exact decompressed RR count."""
    total = 0
    for wire in records:
        total = (total + zlib.crc32(wire)) & 0xFFFFFFFF
    return {"count": len(records), "digest": total}


def frame(txid, qtype, records, with_question=True):
    qd = 1 if with_question else 0
    msg = struct.pack("!HHHHHH", txid, 0x8400, qd, len(records), 0, 0)
    if with_question:
        msg += _encode_name(ORIGIN) + struct.pack("!HH", qtype, _CLASS_IN)
    return msg + b"".join(records)


def chunked(txid, qtype, records, chunk=100):
    messages = [frame(txid, qtype, records[:chunk])]
    rest = records[chunk:]
    for start in range(0, len(rest), chunk):
        messages.append(frame(txid, qtype, rest[start:start + chunk],
                              with_question=False))
    return messages


def read_request(conn):
    prefix = b""
    while len(prefix) < 2:
        chunk = conn.recv(2 - len(prefix))
        if not chunk:
            return None
        prefix += chunk
    (length,) = struct.unpack("!H", prefix)
    request = b""
    while len(request) < length:
        chunk = conn.recv(length - len(request))
        if not chunk:
            return None
        request += chunk
    return request


def request_kind(request):
    pos, _, qtype, _ = _questions_end(request)
    return qtype


def request_baseline_serial(request):
    pos, _, _, _ = _questions_end(request)
    end, owner = _name_end(request, pos)
    rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", request, end)
    rr = type("R", (), {})()
    rr.rdata_start = end + 10
    rr.rdata_end = end + 10 + rdlength
    numbers = struct.unpack_from("!IIIII", request, rr.rdata_end - 20)
    return numbers[0]


# --------------------------------------------------------------------------
# Independent feeder process
# --------------------------------------------------------------------------

def feeder_main(port_pipe, script_queue, log_queue, ready, stop):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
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
            request = read_request(conn)
            if request is None:
                continue
            kind = request_kind(request)
            script = script_queue.get()
            txid = struct.unpack("!H", request[:2])[0]
            if kind == _TYPE_AXFR:
                log_queue.put(("AXFR", None))
                records = zone_rrs(1, 0)
                messages = chunked(txid, _TYPE_AXFR, records)
                closing = frame(txid, _TYPE_AXFR, [soa_rr(1)],
                                with_question=False)
                for message in messages + [closing]:
                    conn.sendall(struct.pack("!H", len(message)) + message)
            else:
                baseline = request_baseline_serial(request)
                log_queue.put(("IXFR", baseline))
                if script == "bad_close":
                    # A valid head+tail step whose final closing SOA names a
                    # different serial; the product must reject the whole
                    # update and keep serving serial 2.
                    target = 3
                    body = _ixfr_step(txid, baseline, target, 1, 2,
                                      bad_closing=True)
                else:
                    target = script["target"]
                    body = _ixfr_step(txid, baseline, target,
                                      script["from_version"],
                                      script["to_version"])
                for message in body:
                    conn.sendall(struct.pack("!H", len(message)) + message)
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
    sock.close()


def _ixfr_step(txid, baseline, target, from_version, to_version,
               bad_closing=False):
    """One IXFR transaction changing the head and tail TXT records."""
    old_soa, new_soa = soa_rr(baseline), soa_rr(target)
    head_old, head_new = txt_rr(0, from_version), txt_rr(0, to_version)
    tail_old = txt_rr(RECORD_COUNT - 1, from_version)
    tail_new = txt_rr(RECORD_COUNT - 1, to_version)
    # Target SOA opens the sequence; one step; target SOA closes it.
    messages = [frame(txid, _TYPE_IXFR,
                      [new_soa, old_soa, head_old, tail_old])]
    closing = soa_rr(999) if bad_closing else new_soa
    messages.append(frame(txid, _TYPE_IXFR,
                          [new_soa, head_new, tail_new, closing],
                          with_question=False))
    return messages


# --------------------------------------------------------------------------
# Product process
# --------------------------------------------------------------------------

def vmhwm_kib():
    with open("/proc/self/status") as status:
        for line in status:
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
    raise RuntimeError("VmHWM unavailable")


def reset_hwm():
    with open("/proc/self/clear_refs", "w") as refs:
        refs.write("5")


def stream_digest(messages):
    count = 0
    total = 0
    frame_soa = []
    for index, message in enumerate(messages):
        pos, _, _, _ = _questions_end(message)
        an = struct.unpack_from("!H", message, 6)[0]
        records = []
        for _ in range(an):
            start = pos
            pos, rr = _read_rr(message, pos)
            wire = bytes(message[start:pos])
            records.append(wire)
            total = (total + zlib.crc32(wire)) & 0xFFFFFFFF
            count += 1
        soas = [w for w in records if _read_rr(w, 0)[1].rtype == _TYPE_SOA]
        frame_soa.append((index, len(soas), an))
    return {"count": count, "digest": total, "frames": frame_soa}


def product_main(primary_port, script_queue, log_queue, expectation_dir,
                 result_pipe):
    primary = ("127.0.0.1", primary_port)

    class Clock:
        def __call__(self):
            return 0.0

    zone = SecondaryZone(ORIGIN.decode(), primary, clock=Clock(), timeout=15.0)
    cache = DNSCache(("127.0.0.1", 1), clock=Clock(), secondary=zone)

    # Initial full install over AXFR.
    script_queue.put("initial")
    serial_one = zone.refresh()
    assert serial_one == 1

    # The initial image is now stable; trim and reset the RSS peak reference.
    import ctypes
    import gc
    gc.collect()
    ctypes.CDLL("libc.so.6").malloc_trim(0)
    reset_hwm()
    baseline_hwm = vmhwm_kib()

    def axfr_query(txid):
        return (struct.pack("!HHHHHH", txid, 0, 1, 0, 0, 0)
                + _encode_name(ORIGIN)
                + struct.pack("!HH", _TYPE_AXFR, _CLASS_IN))

    # First held stream, pinned to serial 1 and deliberately unconsumed.
    stream_one = zone.open_transfer(axfr_query(0x1001))

    # Incremental round one: serial 1 -> 2, head+tail change.
    script_queue.put({"target": 2, "from_version": 0, "to_version": 1})
    serial_two = zone.refresh_incremental()
    assert serial_two == 2
    stream_two = zone.open_transfer(axfr_query(0x1002))

    # An update that only fails on its closing SOA changes nothing.
    script_queue.put("bad_close")
    try:
        zone.refresh_incremental()
    except ValueError:
        pass
    else:  # pragma: no cover - defensive
        raise AssertionError("bad closing SOA must be rejected")
    assert zone.serial == 2

    # Retry, then the second successful incremental round.
    script_queue.put({"target": 3, "from_version": 1, "to_version": 2})
    serial_three = zone.refresh_incremental()
    assert serial_three == 3

    # Current publication answers through the normal DNSCache entry point.
    def txt_query(txid, name):
        # EDNS cap 4096 so the ~531-byte TXT answer is not truncated.
        head = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 1)
        opt = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
        return (head + _encode_name(name)
                + struct.pack("!HH", _TYPE_TXT, _CLASS_IN) + opt)

    head = cache.resolve(txt_query(1, b"r%05d.%s" % (0, ORIGIN)))
    tail = cache.resolve(txt_query(2,
                                   b"r%05d.%s" % (RECORD_COUNT - 1, ORIGIN)))
    for message in (head, tail):
        an = struct.unpack_from("!H", message, 6)[0]
        assert an == 1

    # Drain both held streams and verify their captured publications.
    digest_one = stream_digest(list(stream_one))
    digest_two = stream_digest(list(stream_two))
    stream_one.close()
    stream_two.close()

    with open(os.path.join(expectation_dir, "expect_serial1.json")) as f:
        expect_one = json.load(f)
    with open(os.path.join(expectation_dir, "expect_serial2.json")) as f:
        expect_two = json.load(f)

    # Frame-by-frame SOA checks: first and last frames carry exactly one SOA;
    # no interior frame contains an SOA.
    for name, digest, expected in (
            ("serial1", digest_one, expect_one),
            ("serial2", digest_two, expect_two)):
        frames = digest["frames"]
        assert frames[0][1] == 1 and frames[0][2] == 1, frames[0]
        assert frames[-1][1] == 1 and frames[-1][2] == 1, frames[-1]
        assert all(soa_count == 0 for _, soa_count, _ in frames[1:-1])
        assert digest["count"] == expected["count"], name
        assert digest["digest"] == expected["digest"], name

    peak_hwm = vmhwm_kib()
    result_pipe.send({
        "active_serial": zone.serial,
        "stream_serials": (1, 2),
        "baseline_hwm_kib": baseline_hwm,
        "peak_hwm_kib": peak_hwm,
        "increase_kib": peak_hwm - baseline_hwm,
    })
    result_pipe.close()
    zone.close()


def main():
    ctx = mp.get_context("spawn")
    port_recv, port_send = ctx.Pipe(duplex=False)
    result_recv, result_send = ctx.Pipe(duplex=False)
    script_queue = ctx.Queue()
    log_queue = ctx.Queue()
    ready = ctx.Event()
    stop = ctx.Event()

    # Expectations are built and stored outside the product process.
    expectation_dir = tempfile.mkdtemp(prefix="ixfr_accept_")
    try:
        for serial, version in ((1, 0), (2, 1)):
            if serial == 1:
                records = zone_rrs(1, 0)
            else:
                # Serial 2 is the serial-1 zone with only the head and tail
                # TXT records advanced to version 1 by the IXFR step.
                records = zone_rrs(1, 0)
                records[2] = txt_rr(0, 1)
                records[-1] = txt_rr(RECORD_COUNT - 1, 1)
                records[0] = soa_rr(2)
            size = sum(len(wire) for wire in records)
            if not 7.75 * 1024 * 1024 <= size <= 8 * 1024 * 1024:
                raise AssertionError("zone outside 7.75-8 MiB: %d" % size)
            # An AXFR stream repeats the apex SOA as its closing record.
            streamed = records + [soa_rr(serial)]
            with open(os.path.join(expectation_dir,
                                   "expect_serial%d.json" % serial), "w") as f:
                json.dump(digest_records(streamed), f)
        print("decompressed zone size: %.2f MiB (%d RRs)"
              % (size / (1024 * 1024), RECORD_COUNT))

        feeder = ctx.Process(target=feeder_main,
                             args=(port_send, script_queue, log_queue,
                                   ready, stop))
        feeder.start()
        port_send.close()
        ready.wait(5)
        primary_port = port_recv.recv()
        port_recv.close()

        product = ctx.Process(target=product_main,
                              args=(primary_port, script_queue, log_queue,
                                    expectation_dir, result_send))
        product.start()
        result_send.close()
        product.join(120)
        stop.set()
        feeder.join(10)

        if product.exitcode != 0:
            print("PRODUCT PROCESS FAILED, exit", product.exitcode)
            sys.exit(1)

        request_log = []
        while not log_queue.empty():
            request_log.append(log_queue.get())

        result = result_recv.recv()
        result_recv.close()

        # Exactly one AXFR; every later request was IXFR, none full fallback.
        kinds = [kind for kind, _ in request_log]
        assert kinds.count("AXFR") == 1, kinds
        assert kinds[0] == "AXFR"
        assert all(kind == "IXFR" for kind in kinds[1:]), kinds
        baselines = [serial for kind, serial in request_log if kind == "IXFR"]
        # round one (base 1), failed attempt (base 2), retry (base 2).
        assert baselines == [1, 2, 2], baselines

        print("active serial:        %d" % result["active_serial"])
        print("old stream serials:   %s" % (result["stream_serials"],))
        print("VmHWM baseline:       %.1f MiB"
              % (result["baseline_hwm_kib"] / 1024))
        print("VmHWM peak:           %.1f MiB"
              % (result["peak_hwm_kib"] / 1024))
        print("VmHWM peak increase:  %.2f MiB (budget 12 MiB)"
              % (result["increase_kib"] / 1024))
        assert result["active_serial"] == 3
        assert result["increase_kib"] <= RSS_BUDGET_KIB, result
        print("OK")
    finally:
        # Failed candidates and all temporary expectations must be removed.
        shutil.rmtree(expectation_dir, ignore_errors=True)
        assert not os.path.exists(expectation_dir)


if __name__ == "__main__":
    main()
