"""SecondaryZone acceptance tests: real AXFR over loopback TCP.

A scripted primary serves full zones as two-byte-length-prefixed DNS frames
on 127.0.0.1.  Every synchronization uses Events or held sockets -- no
sleeps, no public network.  Observations go through SecondaryZone.refresh()
and DNSCache.resolve()/submit() against real wire messages.
"""
import socket
import struct
import threading
import unittest

from dns_cache import (
    DNSCache, SecondaryZone, _name_end, _encode_name,
    _TYPE_A, _TYPE_NS, _TYPE_CNAME, _TYPE_SOA, _TYPE_TXT, _TYPE_AAAA,
    _TYPE_AXFR, _CLASS_IN,
)

TYPE_OPT = 41


# --------------------------------------------------------------------------
# Wire builders
# --------------------------------------------------------------------------

def qname(name):
    return _encode_name(name)


def make_query(txid, name, qtype=_TYPE_A, rd=True, udp_size=None, qclass=_CLASS_IN):
    head = struct.pack("!HHHHHH", txid, 0x0100 if rd else 0, 1, 0, 0,
                       udp_size is not None)
    q = head + qname(name) + struct.pack("!HH", qtype, qclass)
    if udp_size is not None:
        q += b"\x00" + struct.pack("!HHIH", TYPE_OPT, udp_size, 0, 0)
    return q


def soa_rdata(serial, expire=12, minimum=60, mname=b"ns1.lab.test",
              rname=b"hostmaster.lab.test", refresh=3600, retry=900):
    # SOA RDATA order: MNAME, RNAME, SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM.
    return (_encode_name(mname) + _encode_name(rname)
            + struct.pack("!IIIII", serial, refresh, retry, expire, minimum))


def rr(owner, rtype, ttl, rdata, rclass=_CLASS_IN):
    return (_encode_name(owner)
            + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata)


def name_rr(owner, rtype, ttl, target):
    return rr(owner, rtype, ttl, _encode_name(target))


def txt_rdata(payload=b"hello"):
    return bytes([len(payload)]) + payload


def axfr_frame(txid, records, *, with_question=True, flags=0x8400):
    """Build one authoritative NOERROR AXFR response frame's message."""
    qd = 1 if with_question else 0
    msg = struct.pack("!HHHHHH", txid, flags, qd, len(records), 0, 0)
    if with_question:
        msg += qname(b"lab.test") + struct.pack("!HH", _TYPE_AXFR, _CLASS_IN)
    msg += b"".join(records)
    return msg


def frame2(message):
    return struct.pack("!H", len(message)) + message


class ReadMessage:
    def __init__(self, msg):
        self.msg = msg
        self.txid, self.flags, self.qd, self.an, self.ns, self.ar = \
            struct.unpack_from("!HHHHHH", msg, 0)
        pos = 12
        self.question = None
        if self.qd:
            end, self.qname = _name_end(msg, pos)
            self.qtype, self.qclass = struct.unpack_from("!HH", msg, end)
            pos = end + 4
            self.question = bytes(msg[12:pos])
        self.sections = []
        for count in (self.an, self.ns, self.ar):
            records = []
            for _ in range(count):
                start = pos
                pos, owner = _name_end(msg, pos)
                rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", msg, pos)
                pos += 10
                rdata = bytes(msg[pos:pos + rdlength])
                records.append({"owner": owner, "type": rtype, "class": rclass,
                                "ttl": ttl, "rdata": rdata, "start": start,
                                "rdata_off": pos})
                pos += rdlength
            self.sections.append(records)
        self.answers, self.authorities, self.additionals = self.sections
        assert pos == len(msg), "trailing bytes in message"

    @property
    def rcode(self):
        return self.flags & 0x0F

    def name_in(self, record):
        _, name = _name_end(self.msg, record["rdata_off"])
        return name


class FakeClock:
    def __init__(self, value=0.0):
        self.value = value

    def __call__(self):
        return self.value


# --------------------------------------------------------------------------
# Scripted AXFR primary over loopback TCP
# --------------------------------------------------------------------------

class AXFRPrimary:
    """Serves scripted frame sequences per connection; records requests."""

    def __init__(self, server=None):
        self.requests = []
        self.connections = threading.Event()
        self._stop = threading.Event()
        self._scripts = []
        self._lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.address = self.sock.getsockname()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def script(self, messages, fragment=None, hold_after=None,
               gate=None, release=None):
        """Queue one connection's behavior.

        messages: full DNS messages (frames are length-prefixed on send).
        fragment: optional send chunk size to force segmented reads.
        hold_after: send this many messages, then block on ``release``.
        """
        with self._lock:
            self._scripts.append(
                dict(messages=list(messages), fragment=fragment,
                     hold_after=hold_after, gate=gate, release=release))

    def _accept_loop(self):
        while not self._stop.is_set():
            self.sock.settimeout(0.05)
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            with self._lock:
                script = self._scripts.pop(0) if self._scripts else None
            if script is None:
                conn.close()
                return
            conn.settimeout(3.0)
            prefix = b""
            while len(prefix) < 2:
                chunk = conn.recv(2 - len(prefix))
                if not chunk:
                    return
                prefix += chunk
            (length,) = struct.unpack("!H", prefix)
            query = b""
            while len(query) < length:
                chunk = conn.recv(length - len(query))
                if not chunk:
                    return
                query += chunk
            self.requests.append(query)
            self.connections.set()
            sent = 0
            for message in script["messages"]:
                data = frame2(message)
                if script["fragment"]:
                    step = script["fragment"]
                    for i in range(0, len(data), step):
                        conn.sendall(data[i:i + step])
                else:
                    conn.sendall(data)
                sent += 1
                if script["hold_after"] is not None and sent == script["hold_after"]:
                    if script["gate"]:
                        script["gate"].set()
                    if script["release"]:
                        script["release"].wait(5)
            # Hold the socket open briefly so the client must complete on the
            # closing SOA rather than peer EOF; the client closes first.
            try:
                conn.settimeout(0.5)
                conn.recv(1)
            except OSError:
                pass
        except (OSError, ValueError):
            # The client may close mid-frame or send a deliberately short
            # frame during negative-path tests; nothing to serve afterwards.
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        self._thread.join()
        self.sock.close()


# --------------------------------------------------------------------------
# Zone builders
# --------------------------------------------------------------------------

def base_records(serial, *, expire=12, minimum=60):
    """SOA (open), apex NS, wildcard A, leaf A; closing SOA added by caller."""
    soa = rr(b"lab.test", _TYPE_SOA, 300, soa_rdata(serial, expire, minimum))
    apex_ns = name_rr(b"lab.test", _TYPE_NS, 3600, b"ns1.lab.test")
    apex_ns2 = name_rr(b"lab.test", _TYPE_NS, 3600, b"ns2.outside.test")
    wildcard = rr(b"*.lab.test", _TYPE_A, 60, b"\x0a\x00\x01\x01")
    # child.lab.test has no record at all, so the nearest existing ancestor
    # of x.child.lab.test is the apex and its wildcard matches; branch.* is
    # an empty non-terminal and blocks the wildcard for x.branch.*.
    leaf = rr(b"leaf.branch.lab.test", _TYPE_A, 60, b"\x0a\x00\x02\x02")
    return [soa, apex_ns, apex_ns2, wildcard, leaf]


def delegated_records(serial, *, expire=12, minimum=60):
    """Zone serial 0 adding a child.lab.test delegation with glue."""
    soa = rr(b"lab.test", _TYPE_SOA, 300, soa_rdata(serial, expire, minimum))
    apex_ns = name_rr(b"lab.test", _TYPE_NS, 3600, b"ns1.lab.test")
    wildcard = rr(b"*.lab.test", _TYPE_A, 60, b"\x0a\x00\x01\x01")
    leaf = rr(b"leaf.branch.lab.test", _TYPE_A, 60, b"\x0a\x00\x02\x02")
    child_ns1 = name_rr(b"child.lab.test", _TYPE_NS, 3600, b"ns1.child.lab.test")
    child_ns2 = name_rr(b"child.lab.test", _TYPE_NS, 3600, b"ns2.outside.test")
    glue_a = rr(b"ns1.child.lab.test", _TYPE_A, 3600, b"\x0a\x00\x09\x01")
    glue_aaaa = rr(b"ns1.child.lab.test", _TYPE_AAAA, 3600,
                   b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x01")
    return [soa, apex_ns, wildcard, leaf, child_ns1, child_ns2,
            glue_a, glue_aaaa]


def glue_heavy_records(serial):
    """A delegation whose A+AAAA glue needs a larger UDP cap than 512."""
    soa = rr(b"lab.test", _TYPE_SOA, 300, soa_rdata(serial))
    apex_ns = name_rr(b"lab.test", _TYPE_NS, 3600, b"ns1.lab.test")
    ns_targets = [b"g%d.sub.lab.test" % i for i in range(6)]
    recs = [soa, apex_ns]
    for target in ns_targets:
        recs.append(name_rr(b"sub.lab.test", _TYPE_NS, 3600, target))
    for i, target in enumerate(ns_targets):
        recs.append(rr(target, _TYPE_A, 3600, bytes([10, 9, 0, i + 1])))
        recs.append(rr(target, _TYPE_AAAA, 3600,
                       b"\x20\x01\x0d\xb8" + bytes([0, 0, 0, 0, 0, 0, 0, 0,
                                                    0, 0, 0, i + 1])))
    recs.append(soa)
    return recs


class SecondaryTestBase(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.primary = AXFRPrimary()
        self.addCleanup(self.primary.close)

    def zone(self, **kwargs):
        return SecondaryZone("lab.test", self.primary.address,
                             clock=self.clock, **kwargs)

    def txid_for(self, zone, refresh_number):
        """Expected txid: seed 0x4241, each refresh increments by one."""
        return (0x4241 + refresh_number) & 0xFFFF

    def framed(self, zone, refresh_number, records):
        """Frames carrying the txid of the given 1-based refresh number."""
        txid = self.txid_for(zone, refresh_number)
        opening = records[0]
        return [axfr_frame(txid, records), axfr_frame(txid, [opening])]

    def cache(self, zone=None, upstream=None, **kwargs):
        upstream = upstream or self._dummy_upstream()
        return DNSCache(upstream, clock=self.clock, secondary=zone, **kwargs)

    def _routing_upstream(self):
        import os
        import sys
        sys.path.insert(0, os.path.dirname(__file__))
        import test_dns_cache_edns as edns
        upstream = edns.FakeUpstream(
            lambda q: edns.response_for(q, answers=[edns.a_record(60)]))
        self.addCleanup(upstream.close)
        return upstream

    def _dummy_upstream(self):
        return ("127.0.0.1", 1)


class RefreshLifecycleTest(SecondaryTestBase):
    def _silent_udp(self):
        """A UDP upstream that would fail any forwarded query."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(0.5)
        self.addCleanup(sock.close)
        return sock, sock.getsockname()

    def test_first_transfer_serves_wildcard_and_negatives(self):
        z = self.zone()
        # Before the first refresh: in-zone names are SERVFAIL, never forwarded.
        silent, silent_addr = self._silent_udp()
        cache = DNSCache(silent_addr, clock=self.clock, secondary=z)
        msg = ReadMessage(cache.resolve(make_query(1, b"x.child.lab.test")))
        self.assertEqual(msg.rcode, 2)
        self.assertEqual((msg.an, msg.ns, msg.ar), (0, 0, 0))

        records = base_records(4294967295)
        self.primary.script(self.framed(z, 1, records))
        serial = z.refresh()
        self.assertEqual(serial, 4294967295)
        self.assertEqual(z.serial, 4294967295)
        # The request was a single-question AXFR over TCP with no OPT.
        request = self.primary.requests[0]
        rq = ReadMessage(request)
        self.assertEqual(rq.qtype, _TYPE_AXFR)
        self.assertEqual((rq.qd, rq.an, rq.ns, rq.ar), (1, 0, 0, 0))
        self.assertEqual(rq.qname, b"lab.test")

        # Wildcard positive answer, owner rewritten to the queried name.
        msg = ReadMessage(cache.resolve(make_query(2, b"x.child.lab.test")))
        self.assertEqual(msg.rcode, 0)
        self.assertTrue(msg.flags & 0x0400 and msg.flags & 0x0080)
        self.assertFalse(msg.flags & 0x0020)
        self.assertEqual(len(msg.answers), 1)
        self.assertEqual((msg.answers[0]["owner"], msg.answers[0]["type"]),
                         (b"x.child.lab.test", _TYPE_A))
        self.assertEqual(msg.answers[0]["rdata"], b"\x0a\x00\x01\x01")
        self.assertEqual(msg.answers[0]["ttl"], 60)  # no TTL aging

        # branch.lab.test exists only as an empty non-terminal: NODATA.
        msg = ReadMessage(cache.resolve(make_query(3, b"branch.lab.test")))
        self.assertEqual(msg.rcode, 0)
        self.assertEqual(msg.answers, [])
        self.assertEqual(len(msg.authorities), 1)
        soa = msg.authorities[0]
        self.assertEqual(soa["type"], _TYPE_SOA)
        self.assertEqual(soa["ttl"], min(300, 60))

        # x.branch.lab.test does not exist; the only wildcard is directly
        # under the apex, not below the nearest ancestor branch.
        msg = ReadMessage(cache.resolve(make_query(4, b"x.branch.lab.test")))
        self.assertEqual(msg.rcode, 3)
        self.assertEqual(msg.answers, [])
        self.assertEqual(msg.authorities[0]["type"], _TYPE_SOA)
        self.assertEqual(msg.authorities[0]["ttl"], min(300, 60))
        # No datagram ever reached the forwarding upstream.
        silent.settimeout(0.1)
        with self.assertRaises(socket.timeout):
            silent.recv(65535)

    def test_expiry_boundary_and_failed_refresh_keep_old_image(self):
        z = self.zone()
        records = base_records(4294967295, expire=12)
        self.primary.script(self.framed(z, 1, records))
        z.refresh()
        cache = self.cache(z)
        # t=12 is the boundary: EXPIRE is measured as now < start+expire.
        self.clock.value = 11
        msg = ReadMessage(cache.resolve(make_query(1, b"x.lab.test")))
        self.assertEqual(msg.rcode, 0)
        self.clock.value = 12
        msg = ReadMessage(cache.resolve(make_query(2, b"x.lab.test")))
        self.assertEqual(msg.rcode, 2)
        # serial retained for comparison even after expiry.
        self.assertEqual(z.serial, 4294967295)

        # A candidate that ends with a mismatched closing SOA is rejected;
        # the old image (still expired) keeps its serial and SERVFAILs.
        bad = base_records(4294967295, expire=12)
        bad_closing = rr(b"lab.test", _TYPE_SOA, 300, soa_rdata(4294967294))
        self.primary.script([axfr_frame(self.txid_for(z, 2), bad),
                             axfr_frame(self.txid_for(z, 2), [bad_closing])])
        with self.assertRaises(ValueError):
            z.refresh()
        self.assertEqual(z.serial, 4294967295)

    def test_paused_transfer_keeps_serving_old_image(self):
        z = self.zone()
        self.primary.script(self.framed(z, 1, base_records(4294967295)))
        z.refresh()
        cache = self.cache(z)
        gate, release = threading.Event(), threading.Event()
        candidate = delegated_records(0)
        # First frame delivered, then the connection is held before the end.
        self.primary.script(
            [axfr_frame(self.txid_for(z, 2), candidate)],
            hold_after=1, gate=gate, release=release)
        done = threading.Event()

        def run():
            try:
                z.refresh()
            except ValueError:
                pass
            done.set()

        thread = threading.Thread(target=run)
        thread.start()
        self.assertTrue(gate.wait(3))
        # Old wildcard answer still delivered while the candidate is open.
        msg = ReadMessage(cache.resolve(make_query(9, b"x.lab.test")))
        self.assertEqual(msg.answers[0]["rdata"], b"\x0a\x00\x01\x01")
        self.assertFalse(done.wait(0.1))
        release.set()
        self.assertTrue(done.wait(3))
        thread.join(3)

    def test_serial_zero_delegation_referral_and_glue(self):
        z = self.zone()
        self.primary.script(self.framed(z, 1, base_records(4294967295)))
        z.refresh()
        # serial 0 follows 2^32-1 (diff 1): accepted.
        self.primary.script(self.framed(z, 2, delegated_records(0)))
        self.assertEqual(z.refresh(), 0)
        silent, silent_addr = self._silent_udp()
        cache = DNSCache(silent_addr, clock=self.clock, secondary=z)

        for qname_ in (b"x.child.lab.test", b"child.lab.test",
                       b"ns1.child.lab.test"):
            msg = ReadMessage(cache.resolve(make_query(5, qname_)))
            self.assertEqual(msg.rcode, 0, qname_)
            self.assertFalse(msg.flags & 0x0400, "referral must clear AA")
            self.assertEqual(msg.answers, [])
            owners = {(r["owner"], r["type"]) for r in msg.authorities}
            self.assertEqual(owners,
                             {(b"child.lab.test", _TYPE_NS)})
            glue = {(r["owner"], r["type"]) for r in msg.additionals}
            # In-zone NS target gets both A and AAAA glue; the outside
            # target gets none without any new query or cache borrowing.
            self.assertEqual(glue,
                             {(b"ns1.child.lab.test", _TYPE_A),
                              (b"ns1.child.lab.test", _TYPE_AAAA)})
        silent.settimeout(0.1)
        with self.assertRaises(socket.timeout):
            silent.recv(65535)

        # Apex NS remains an authoritative positive answer, not a referral.
        msg = ReadMessage(cache.resolve(make_query(6, b"lab.test", _TYPE_NS)))
        self.assertTrue(msg.flags & 0x0400)
        self.assertEqual({r["type"] for r in msg.answers}, {_TYPE_NS})

        # An out-of-zone name uses the original forwarding path.
        routed = self._routing_upstream()
        cache2 = DNSCache(routed.address, clock=self.clock, secondary=z)
        msg = ReadMessage(cache2.resolve(make_query(7, b"other.example")))
        self.assertEqual(msg.rcode, 0)
        self.assertEqual(len(routed.udp_queries), 1)

    def test_stale_serial_rejected_and_equal_serial_reconfirms(self):
        z = self.zone()
        self.primary.script(self.framed(z, 1, base_records(4294967295)))
        z.refresh()
        # Going backwards (diff 2^32-1) is rejected.
        self.primary.script(self.framed(z, 2, base_records(4294967294)))
        with self.assertRaises(ValueError):
            z.refresh()
        self.assertEqual(z.serial, 4294967295)

        # Same serial, different content: rejected.
        different = base_records(4294967295)
        different.append(rr(b"extra.lab.test", _TYPE_A, 60, b"\x0a\x00\x03\x03"))
        self.primary.script(self.framed(z, 3, different))
        with self.assertRaises(ValueError):
            z.refresh()

        # Let the first image expire, then reconfirm with equivalent content
        # delivered in another order and different name casing.
        self.clock.value = 12
        msg = ReadMessage(self.cache(z).resolve(make_query(1, b"x.lab.test")))
        self.assertEqual(msg.rcode, 2)
        reordered = [
            rr(b"LAB.TEST", _TYPE_SOA, 300, soa_rdata(4294967295, expire=12)),
            rr(b"*.LAB.TEST", _TYPE_A, 60, b"\x0a\x00\x01\x01"),
            name_rr(b"lab.test", _TYPE_NS, 3600, b"ns2.outside.test"),
            rr(b"LEAF.BRANCH.LAB.TEST", _TYPE_A, 60, b"\x0a\x00\x02\x02"),
            name_rr(b"lab.test", _TYPE_NS, 3600, b"ns1.lab.test"),
        ]
        self.primary.script(self.framed(z, 4, reordered))
        self.assertEqual(z.refresh(), 4294967295)
        # Validity restarts from the completion clock (t=12, EXPIRE 12):
        # the boundary t=24 is now the expiry instant.
        self.clock.value = 23
        msg = ReadMessage(self.cache(z).resolve(make_query(2, b"x.lab.test")))
        self.assertEqual(msg.rcode, 0)
        self.clock.value = 24
        msg = ReadMessage(self.cache(z).resolve(make_query(3, b"x.lab.test")))
        self.assertEqual(msg.rcode, 2)

    def test_close_and_concurrent_refresh_contract(self):
        z = self.zone()
        z.close()
        with self.assertRaises(RuntimeError):
            z.refresh()  # closed before any transfer
        z2 = self.zone()
        self.primary.script(self.framed(z2, 1, base_records(4294967295)))
        z2.refresh()
        gate, release = threading.Event(), threading.Event()
        candidate = base_records(4294967295)
        # Hold after the first frame; the closing SOA still follows once
        # released, so the in-flight refresh completes successfully.
        txid = self.txid_for(z2, 2)
        self.primary.script(
            [axfr_frame(txid, candidate),
             axfr_frame(txid, [candidate[0]], with_question=False)],
            hold_after=1, gate=gate, release=release)
        errors = []

        def second():
            try:
                z2.refresh()
            except RuntimeError as exc:
                errors.append(exc)

        thread = threading.Thread(target=second)
        thread.start()
        self.assertTrue(gate.wait(3))
        # A concurrent refresh fails without opening a second connection.
        before = len(self.primary.requests)
        with self.assertRaises(RuntimeError):
            z2.refresh()
        self.assertEqual(len(self.primary.requests), before)
        release.set()
        thread.join(3)
        self.assertEqual(errors, [])
        z2.close()
        z2.close()  # idempotent
        with self.assertRaises(RuntimeError):
            z2.refresh()
        msg = ReadMessage(self.cache(z2).resolve(make_query(1, b"x.lab.test")))
        self.assertEqual(msg.rcode, 2)


class FrameValidationTest(SecondaryTestBase):
    def _expect_value_error(self, messages):
        z = self.zone()
        self.primary.script(messages)
        with self.assertRaises(ValueError):
            z.refresh()
        self.assertIsNone(z.serial)

    def test_segmented_frame_read(self):
        z = self.zone()
        records = base_records(1)
        self.primary.script(self.framed(z, 1, records), fragment=3)
        self.assertEqual(z.refresh(), 1)

    def test_question_required_in_first_frame_optional_after(self):
        records = base_records(1)
        z = self.zone()
        txid = self.txid_for(z, 1)
        # First frame without question -> ValueError.
        self.primary.script([axfr_frame(txid, records, with_question=False),
                             axfr_frame(txid, [records[0]])])
        with self.assertRaises(ValueError):
            z.refresh()
        # Subsequent frame may omit the question.
        z2 = self.zone()
        txid2 = self.txid_for(z2, 1)
        self.primary.script([axfr_frame(txid2, records),
                             axfr_frame(txid2, [records[0]], with_question=False)])
        self.assertEqual(z2.refresh(), 1)

    def test_records_may_be_unordered_across_frames(self):
        soa = rr(b"lab.test", _TYPE_SOA, 300, soa_rdata(7))
        apex_ns = name_rr(b"lab.test", _TYPE_NS, 3600, b"ns1.lab.test")
        host = rr(b"host.lab.test", _TYPE_A, 60, b"\x01\x02\x03\x04")
        # A compression pointer (0xc00c -> the question's origin) in an owner
        # name, resolved relative to the current frame's own question.
        comp_ns = (b"\xc0\x0c"
                   + struct.pack("!HHIH", _TYPE_NS, _CLASS_IN, 3600,
                                 len(_encode_name(b"ns1.lab.test")))
                   + _encode_name(b"ns1.lab.test"))
        z = self.zone()
        txid = self.txid_for(z, 1)
        self.primary.script([
            axfr_frame(txid, [soa, host, comp_ns]),
            axfr_frame(txid, [apex_ns, soa], with_question=False),
        ])
        self.assertEqual(z.refresh(), 7)
        cache = self.cache(z)
        msg = ReadMessage(cache.resolve(make_query(1, b"host.lab.test")))
        self.assertEqual((msg.rcode, msg.an), (0, 1))
        msg = ReadMessage(cache.resolve(make_query(2, b"lab.test", _TYPE_NS)))
        self.assertEqual(msg.rcode, 0)
        # The compressed-pointer NS and the plain NS decode identically and
        # therefore merge into one exact-duplicate RR.
        self.assertEqual(len(msg.answers), 1)
        self.assertEqual(msg.answers[0]["owner"], b"lab.test")

    def test_frame_identity_and_section_checks(self):
        records = base_records(1)
        bad_txid = [axfr_frame(7, records), axfr_frame(8, [records[0]])]
        self._expect_value_error(bad_txid)
        z = self.zone()
        txid = self.txid_for(z, 1)
        not_authoritative = [axfr_frame(txid, records, flags=0x8000),
                             axfr_frame(txid, [records[0]])]
        self._expect_value_error(not_authoritative)
        z2 = self.zone()
        txid2 = self.txid_for(z2, 1)
        with_extra = [axfr_frame(txid2, records),
                      axfr_frame(txid2, [records[0],
                                        rr(b"lab.test", _TYPE_A, 60, b"\x01\x02\x03\x04")])]
        self._expect_value_error(with_extra)

    def test_premature_eof_and_zero_frame(self):
        z = self.zone()
        self.primary.script([struct.pack("!H", 100) + b"\x00" * 20])
        with self.assertRaises(ValueError):
            z.refresh()

    def test_frame_count_limit(self):
        # 1025 frames (1024 data frames plus the closing frame) is rejected.
        soa = rr(b"lab.test", _TYPE_SOA, 60, soa_rdata(1))
        apex_ns = name_rr(b"lab.test", _TYPE_NS, 60, b"ns1.lab.test")
        z = self.zone()
        txid = self.txid_for(z, 1)
        frames = [axfr_frame(txid, [soa, apex_ns])]
        frames += [axfr_frame(txid, [rr(b"h%d.lab.test" % i, _TYPE_TXT, 60,
                                        txt_rdata(b"x"))],
                              with_question=False) for i in range(1023)]
        frames.append(axfr_frame(txid, [soa], with_question=False))
        self.primary.script(frames)
        with self.assertRaises(ValueError):
            z.refresh()
        self.assertIsNone(z.serial)

    def test_txt_limit_and_owner_rules(self):
        good_soa = rr(b"lab.test", _TYPE_SOA, 60, soa_rdata(1))
        apex_ns = name_rr(b"lab.test", _TYPE_NS, 60, b"ns1.lab.test")
        ok_txt = rr(b"txt.lab.test", _TYPE_TXT, 60, b"\x05hello")
        records = [good_soa, apex_ns, ok_txt]
        z = self.zone()
        self.primary.script(self.framed(z, 1, records))
        self.assertEqual(z.refresh(), 1)

        max_txt = b"\xff" + b"x" * 255 + b"\xff" + b"x" * 255  # exactly 512
        self.assertEqual(len(max_txt), 512)
        too_long = max_txt + b"\x01x"
        bad = [good_soa, apex_ns,
               rr(b"txt3.lab.test", _TYPE_TXT, 60, too_long)]
        self._expect_value_error(self.framed(self.zone(), 1, bad))

        outside = rr(b"elsewhere.test", _TYPE_A, 60, b"\x01\x02\x03\x04")
        self._expect_value_error(
            self.framed(self.zone(), 1, [good_soa, apex_ns, outside]))

    def test_cname_coexistence_and_delegation_rules(self):
        soa = rr(b"lab.test", _TYPE_SOA, 60, soa_rdata(1))
        apex_ns = name_rr(b"lab.test", _TYPE_NS, 60, b"ns1.lab.test")
        cname = name_rr(b"alias.lab.test", _TYPE_CNAME, 60, b"target.lab.test")
        also_a = rr(b"alias.lab.test", _TYPE_A, 60, b"\x01\x02\x03\x04")
        self._expect_value_error(
            self.framed(self.zone(), 1, [soa, apex_ns, cname, also_a]))

        # Wildcard delegation point is illegal.
        wild_ns = name_rr(b"*.wild.lab.test", _TYPE_NS, 60, b"ns.x.test")
        self._expect_value_error(
            self.framed(self.zone(), 1, [soa, apex_ns, wild_ns]))

        # Nested delegation points are illegal.
        outer = name_rr(b"sub.lab.test", _TYPE_NS, 60, b"ns.x.test")
        inner = name_rr(b"deep.sub.lab.test", _TYPE_NS, 60, b"ns.y.test")
        self._expect_value_error(
            self.framed(self.zone(), 1, [soa, apex_ns, outer, inner]))

        # A non-glue record below a delegation is illegal.
        stray = rr(b"host.sub.lab.test", _TYPE_A, 60, b"\x01\x02\x03\x04")
        self._expect_value_error(
            self.framed(self.zone(), 1, [soa, apex_ns, outer, stray]))

    def test_missing_apex_ns_rejected(self):
        soa = rr(b"lab.test", _TYPE_SOA, 60, soa_rdata(1))
        a = rr(b"host.lab.test", _TYPE_A, 60, b"\x01\x02\x03\x04")
        self._expect_value_error(
            self.framed(self.zone(), 1, [soa, a]))

    def test_ttl_conflict_within_group_rejected(self):
        soa = rr(b"lab.test", _TYPE_SOA, 60, soa_rdata(1))
        apex_ns = name_rr(b"lab.test", _TYPE_NS, 60, b"ns1.lab.test")
        a1 = rr(b"host.lab.test", _TYPE_A, 60, b"\x01\x02\x03\x04")
        a2 = rr(b"host.lab.test", _TYPE_A, 30, b"\x05\x06\x07\x08")
        self._expect_value_error(
            self.framed(self.zone(), 1, [soa, apex_ns, a1, a2]))


class WildcardAndCnameTest(SecondaryTestBase):
    def test_wildcard_nodata_and_cname_owner(self):
        soa = rr(b"lab.test", _TYPE_SOA, 300, soa_rdata(1, minimum=30))
        apex_ns = name_rr(b"lab.test", _TYPE_NS, 60, b"ns1.lab.test")
        wild = rr(b"*.lab.test", _TYPE_A, 60, b"\x0a\x00\x01\x01")
        cname = name_rr(b"alias.lab.test", _TYPE_CNAME, 60, b"target.lab.test")
        target = rr(b"target.lab.test", _TYPE_A, 60, b"\x0a\x00\x02\x01")
        records = [soa, apex_ns, wild, cname, target]
        z = self.zone()
        self.primary.script(self.framed(z, 1, records))
        z.refresh()
        cache = self.cache(z)

        # Wildcard owner exists but has no AAAA: NODATA with SOA.
        msg = ReadMessage(cache.resolve(make_query(1, b"new.lab.test", _TYPE_AAAA)))
        self.assertEqual((msg.rcode, msg.answers), (0, []))
        self.assertEqual(msg.authorities[0]["type"], _TYPE_SOA)

        # CNAME owner returns the CNAME for any type, never chasing target.
        msg = ReadMessage(cache.resolve(make_query(2, b"alias.lab.test", _TYPE_AAAA)))
        self.assertEqual([r["type"] for r in msg.answers], [_TYPE_CNAME])
        self.assertEqual(msg.name_in(msg.answers[0]), b"target.lab.test")

        # A name below an existing empty non-terminal has no wildcard under
        # that ancestor: NXDOMAIN (the apex wildcard is not tried again).
        ent = rr(b"node.b.lab.test", _TYPE_TXT, 60, txt_rdata(b"ent"))
        records_with_ent = records + [ent]
        z2 = self.zone()
        self.primary.script(self.framed(z2, 1, records_with_ent))
        z2.refresh()
        cache2 = self.cache(z2)
        msg = ReadMessage(cache2.resolve(make_query(3, b"a.b.lab.test")))
        self.assertEqual(msg.rcode, 3)
        # A direct child of the apex still matches the apex wildcard.
        msg = ReadMessage(cache2.resolve(make_query(4, b"fresh.lab.test", _TYPE_A)))
        self.assertEqual((msg.rcode, len(msg.answers)), (0, 1))


class TruncationTest(SecondaryTestBase):
    def test_referral_truncated_at_rr_boundary(self):
        z = self.zone()
        records = glue_heavy_records(1)
        # glue_heavy_records already ends with the closing SOA.
        self.primary.script(
            [axfr_frame(self.txid_for(z, 1), records[:-1]),
             axfr_frame(self.txid_for(z, 1), [records[-1]])])
        z.refresh()
        cache = self.cache(z)
        small = ReadMessage(cache.resolve(
            make_query(1, b"x.sub.lab.test", udp_size=512)))
        self.assertTrue(small.flags & 0x0200, "TC must be set")
        self.assertLessEqual(len(small.msg), 512)
        # Question and OPT survive; every remaining record is decodable.
        self.assertEqual(small.qd, 1)
        self.assertEqual(small.additionals[-1]["type"], TYPE_OPT)
        ns_count = len(small.authorities)
        self.assertGreater(ns_count, 0)
        # Some glue had to be dropped; section counts match the wire.
        self.assertEqual(ns_count, 6)
        kept_glue = [r for r in small.additionals if r["type"] != TYPE_OPT]
        self.assertLess(len(kept_glue), 12)
        # All retained additional records are decodable whole RRs.
        self.assertTrue(all(r["type"] in (_TYPE_A, _TYPE_AAAA) for r in kept_glue))

        large = ReadMessage(cache.resolve(
            make_query(2, b"x.sub.lab.test", udp_size=4096)))
        self.assertFalse(large.flags & 0x0200)
        self.assertEqual(len(large.authorities), 6)
        self.assertEqual(len([r for r in large.additionals if r["type"] != TYPE_OPT]), 12)

    def test_edns_identity_preserved(self):
        z = self.zone()
        self.primary.script(self.framed(z, 1, base_records(1)))
        z.refresh()
        cache = self.cache(z)
        msg = ReadMessage(cache.resolve(
            make_query(0xABCD, b"x.lab.test", rd=False, udp_size=1232)))
        self.assertEqual(msg.txid, 0xABCD)
        self.assertFalse(msg.flags & 0x0100)
        self.assertEqual(msg.additionals[-1]["type"], TYPE_OPT)
        # OPT CLASS carries the caller's own cap.
        self.assertEqual(struct.unpack_from("!H", msg.msg,
                                            msg.additionals[-1]["start"] + 3)[0], 1232)


class ManagedModeSecondaryTest(SecondaryTestBase):
    def test_submit_answers_locally_without_slots(self):
        z = self.zone()
        self.primary.script(self.framed(z, 1, base_records(1)))
        z.refresh()
        routed = self._routing_upstream()
        cache = DNSCache(routed.address, clock=self.clock, secondary=z,
                         max_active=1, max_pending=1)
        request = cache.submit(make_query(1, b"x.lab.test"))
        self.assertTrue(request.done())
        msg = ReadMessage(request.result(1))
        self.assertEqual(msg.rcode, 0)
        self.assertEqual(cache.work_counts(), (0, 0))
        self.assertEqual(len(routed.udp_queries), 0)
        # Out-of-zone still schedules an upstream exchange.
        other = cache.submit(make_query(2, b"other.example"))
        other.result(3)
        self.assertEqual(len(routed.udp_queries), 1)
        cache.close()  # only manages cache resources; secondary stays usable
        self.assertEqual(z.serial, 1)


class LimitEnforcementTest(SecondaryTestBase):
    def test_record_count_limit_rejected_but_image_retained(self):
        z = self.zone()
        self.primary.script(self.framed(z, 1, base_records(1)))
        z.refresh()
        soa = rr(b"lab.test", _TYPE_SOA, 60, soa_rdata(2))
        apex_ns = name_rr(b"lab.test", _TYPE_NS, 60, b"ns1.lab.test")
        # The cap is 65536 non-closing RRs; build 65537 (SOA + NS + 65535 TXT).
        txt_records = [rr(b"h%05d.lab.test" % i, _TYPE_TXT, 60, txt_rdata(b"x"))
                       for i in range(65535)]
        txid = self.txid_for(z, 2)
        # A frame's AN count is a uint16, so split the transfer into chunks;
        # well under the 1024-frame limit.
        # A frame's AN count is a uint16 and its total length must fit the
        # 2-byte TCP prefix (< 65535 bytes); these TXT RRs are small but a
        # few thousand still exceed one frame, so chunk tightly.
        body = [soa, apex_ns] + txt_records
        frames = []
        chunk = 1500
        first = True
        for start in range(0, len(body), chunk):
            frames.append(axfr_frame(txid, body[start:start + chunk],
                                     with_question=first))
            first = False
        frames.append(axfr_frame(txid, [soa], with_question=False))
        self.primary.script(frames)
        with self.assertRaises(ValueError):
            z.refresh()
        self.assertEqual(z.serial, 1)
        msg = ReadMessage(self.cache(z).resolve(make_query(1, b"x.lab.test")))
        self.assertEqual(msg.rcode, 0)

    def test_byte_limit_rejected(self):
        z = self.zone()
        self.primary.script(self.framed(z, 1, base_records(1)))
        z.refresh()
        soa = rr(b"lab.test", _TYPE_SOA, 60, soa_rdata(2))
        apex_ns = name_rr(b"lab.test", _TYPE_NS, 60, b"ns1.lab.test")
        # 512-byte RDATA on ~15600 distinct owners totals over 8 MiB of
        # decompressed RR wire while staying under the record-count cap.
        rdata = b"\xff" + b"x" * 255 + b"\xff" + b"x" * 255
        txt = [rr(b"h%05d.lab.test" % i, _TYPE_TXT, 60, rdata)
               for i in range(15600)]
        txid = self.txid_for(z, 2)
        frames = []
        chunk = 60  # ~540 bytes per RR keeps each frame under 65535 bytes
        first = True
        body = [soa, apex_ns] + txt
        for start in range(0, len(body), chunk):
            frames.append(axfr_frame(txid, body[start:start + chunk],
                                     with_question=first))
            first = False
        frames.append(axfr_frame(txid, [soa], with_question=False))
        self.primary.script(frames)
        with self.assertRaises(ValueError):
            z.refresh()
        self.assertEqual(z.serial, 1)


if __name__ == "__main__":
    unittest.main()
