"""EDNS0 / TCP-fallback tests for DNSCache.

Everything runs against scripted UDP+TCP fixtures on 127.0.0.1; no public
network, no sleeps.  All observations are made through real resolve()
calls: returned wire bytes, upstream request counts and cache hit/miss
outcomes.
"""
import socket
import struct
import threading
import unittest
from unittest import mock

from dns_cache import DNSCache, _name_end

TYPE_OPT = 41
OPT_512 = b"\x00" + struct.pack("!HHIH", TYPE_OPT, 512, 0, 0)
OPT_4096 = b"\x00" + struct.pack("!HHIH", TYPE_OPT, 4096, 0, 0)


def edns_query(txid=1, name=b"www.example", udp_size=None, rd=True):
    qname = b"".join(bytes([len(x)]) + x for x in name.split(b".")) + b"\0"
    q = struct.pack("!HHHHHH", txid, 0x0100 if rd else 0, 1, 0, 0,
                    udp_size is not None) + qname + struct.pack("!HH", 1, 1)
    if udp_size is not None:
        q += b"\x00" + struct.pack("!HHIH", TYPE_OPT, udp_size, 0, 0)
    return q


def qend_of(packet):
    end = 12
    while packet[end]:
        end += packet[end] + 1
    return end + 5


def txt_rdata(size):
    out = b""
    while size:
        chunk = min(255, size - 1)
        out += bytes([chunk]) + b"x" * chunk
        size -= chunk + 1
    return out


def txt_record(ttl, size):
    rdata = txt_rdata(size)
    return b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, ttl, len(rdata)) + rdata


def a_record(ttl, ip=b"\x0a\x00\x00\x01"):
    return b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + ip


def response_for(query, answers=(), authorities=(), additionals=(), tc=False,
                 rcode=0, flags=None):
    q_end = qend_of(query)
    if flags is None:
        flags = 0x8180 | (0x0200 if tc else 0) | rcode
    return (query[:2] + struct.pack("!HHHHH", flags, 1, len(answers),
                                    len(authorities), len(additionals))
            + query[12:q_end]
            + b"".join(list(answers) + list(authorities) + list(additionals)))


def tcp_frame(message):
    return struct.pack("!H", len(message)) + message


def parse_wire(msg):
    """Parse a full wire message; assert it consumes exactly len(msg)."""
    txid, flags, _, an, ns, ar = struct.unpack_from("!HHHHHH", msg, 0)
    pos, qname = _name_end(msg, 12)
    qwire = bytes(msg[12:pos + 4])
    pos += 4
    sections = []
    for count in (an, ns, ar):
        records = []
        for _ in range(count):
            start = pos
            pos, _ = _name_end(msg, pos)
            rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", msg, pos)
            pos += 10 + rdlength
            records.append((rtype, rclass, ttl, bytes(msg[start:pos])))
        sections.append(records)
    assert pos == len(msg), "trailing bytes in wire message"
    return txid, flags, qname, qwire, sections


class FakeClock:
    def __init__(self, value=1000.0):
        self.value = value

    def __call__(self):
        return self.value


class FakeUpstream:
    """Scripted UDP+TCP DNS upstream on 127.0.0.1 (same port for both).

    udp_handler(packet) -> response bytes, or None to stay silent.
    tcp_handler(query)  -> framed bytes to send, or None to hold the
                           connection open without answering.
    tcp_fragment        -> chunk size for sending TCP frames piecemeal.
    """

    def __init__(self, udp_handler=None, tcp_handler=None, tcp_fragment=None):
        self.udp_handler = udp_handler
        self.tcp_handler = tcp_handler
        self.tcp_fragment = tcp_fragment
        self.udp_queries = []
        self.tcp_queries = []
        self._held = []
        self._stop = threading.Event()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", self.udp.getsockname()[1]))
        self.tcp.listen(8)
        self.address = self.udp.getsockname()
        self._threads = [threading.Thread(target=self._udp_loop, daemon=True),
                         threading.Thread(target=self._tcp_loop, daemon=True)]
        for thread in self._threads:
            thread.start()

    def _udp_loop(self):
        while not self._stop.is_set():
            self.udp.settimeout(0.05)
            try:
                packet, addr = self.udp.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            self.udp_queries.append(packet)
            handler = self.udp_handler
            response = handler(packet) if handler else None
            if response is not None:
                self.udp.sendto(response, addr)

    def _tcp_loop(self):
        while not self._stop.is_set():
            self.tcp.settimeout(0.05)
            try:
                conn, _ = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._tcp_conn, args=(conn,), daemon=True).start()

    def _tcp_conn(self, conn):
        try:
            conn.settimeout(2.0)
            prefix = b""
            while len(prefix) < 2:
                chunk = conn.recv(2 - len(prefix))
                if not chunk:
                    conn.close()
                    return
                prefix += chunk
            (length,) = struct.unpack("!H", prefix)
            query = b""
            while len(query) < length:
                chunk = conn.recv(length - len(query))
                if not chunk:
                    conn.close()
                    return
                query += chunk
            self.tcp_queries.append((prefix, query))
            handler = self.tcp_handler
            data = handler(query) if handler else None
            if data is None:
                self._held.append(conn)  # stay open but never answer
                return
            if self.tcp_fragment:
                for i in range(0, len(data), self.tcp_fragment):
                    conn.sendall(data[i:i + self.tcp_fragment])
            else:
                conn.sendall(data)
            conn.close()
        except OSError:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        for thread in self._threads:
            thread.join()
        for conn in self._held:
            try:
                conn.close()
            except OSError:
                pass
        self.udp.close()
        self.tcp.close()


class CacheTestCase(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()

    def add_upstream(self, *args, **kwargs):
        upstream = FakeUpstream(*args, **kwargs)
        self.addCleanup(upstream.close)
        return upstream


class EdnsTcpFallbackTest(CacheTestCase):
    def test_tc_udp_falls_back_to_tcp_and_caches_full_response(self):
        answers = [txt_record(300, 120) for _ in range(4)]
        upstream_opt = b"\x00" + struct.pack("!HHIH", TYPE_OPT, 1380, 0x8000, 0)
        additionals = [a_record(300, b"\x0a\x00\x00\x63"), upstream_opt]

        def udp_handler(query):
            return response_for(query, tc=True)  # always truncated over UDP

        def tcp_handler(query):
            return tcp_frame(response_for(query, answers=answers,
                                          additionals=additionals))

        upstream = self.add_upstream(udp_handler, tcp_handler)
        cache = DNSCache(upstream.address, clock=self.clock)

        # Caller 1: 512-byte cap -> truncated at RR boundaries, TC set.
        first = cache.resolve(edns_query(0x1111, b"www.example", 512))
        txid, flags, _, qwire, (an, ns, ar) = parse_wire(first)
        self.assertEqual(txid, 0x1111)
        self.assertTrue(flags & 0x0200, "TC must be set on truncated delivery")
        self.assertLessEqual(len(first), 512)
        self.assertEqual(qwire, b"\x03www\x07example\x00" + struct.pack("!HH", 1, 1))
        # 3 of 4 answers fit; the 4th does not, so retention stops there and
        # the additional A record is dropped as well -- only OPT remains.
        self.assertEqual((len(an), len(ns), len(ar)), (3, 0, 1))
        self.assertEqual(b"".join(r[3] for r in an), b"".join(answers[:3]))
        self.assertEqual(ar[-1][0:3], (TYPE_OPT, 512, 0))
        self.assertEqual(first[-11:], OPT_512)
        self.assertEqual(len(first), 436)

        # Caller 2: same question, 1232-byte cap, different ID and QNAME
        # case -> same cached full response, no new upstream traffic.
        second = cache.resolve(edns_query(0x2222, b"WWW.EXAMPLE", 1232))
        txid, flags, _, qwire, (an, ns, ar) = parse_wire(second)
        self.assertEqual(txid, 0x2222)
        self.assertFalse(flags & 0x0200)
        self.assertEqual(qwire, b"\x03WWW\x07EXAMPLE\x00" + struct.pack("!HH", 1, 1))
        self.assertEqual((len(an), len(ns), len(ar)), (4, 0, 2))
        self.assertEqual(b"".join(r[3] for r in an), b"".join(answers))
        self.assertEqual(ar[-1][0:3], (TYPE_OPT, 1232, 0))
        self.assertEqual(len(second), 584)

        self.assertEqual((cache.hits, cache.misses), (1, 1))
        self.assertEqual(len(upstream.udp_queries), 1)
        self.assertEqual(len(upstream.tcp_queries), 1)
        prefix, tcp_query = upstream.tcp_queries[0]
        self.assertEqual(struct.unpack("!H", prefix)[0], len(tcp_query))
        self.assertEqual(tcp_query, upstream.udp_queries[0])
        # The upstream probe keeps the caller's ID/question, OPT CLASS 4096.
        probe = upstream.udp_queries[0]
        self.assertEqual(probe[:2], b"\x11\x11")
        self.assertEqual(probe[-11:], OPT_4096)
        self.assertIn(b"\x03www\x07example\x00", probe)

    def test_expiry_uses_full_response_ttls(self):
        answers = [txt_record(100, 220), txt_record(100, 220), a_record(5)]
        upstream = self.add_upstream(lambda q: response_for(q, answers=answers))
        cache = DNSCache(upstream.address, clock=self.clock)

        # 512-cap caller never sees the ttl=5 record (truncated away).
        first = cache.resolve(edns_query(1, b"ttl.example", 512))
        _, flags, _, _, (an, _, _) = parse_wire(first)
        self.assertTrue(flags & 0x0200)
        self.assertEqual([r[2] for r in an], [100, 100])

        # Full response is cached unpolluted: all TTLs aged from storage.
        self.clock.value += 4
        second = cache.resolve(edns_query(2, b"ttl.example", 4096))
        _, flags, _, _, (an, _, ar) = parse_wire(second)
        self.assertFalse(flags & 0x0200)
        self.assertEqual([r[2] for r in an], [96, 96, 1])
        self.assertEqual(ar[-1][0:2], (TYPE_OPT, 4096))
        self.assertEqual(len(upstream.udp_queries), 1)

        # Entry still expires at the full response's minimum TTL (5s),
        # even though the small-cap caller never received that record.
        self.clock.value += 2
        third = cache.resolve(edns_query(3, b"ttl.example", 4096))
        self.assertEqual(len(upstream.udp_queries), 2)
        _, _, _, _, (an, _, _) = parse_wire(third)
        self.assertEqual([r[2] for r in an], [100, 100, 5])

    def test_truncation_is_exactly_at_record_boundaries(self):
        answers = [txt_record(60, 200)] * 3        # 212 bytes each
        authorities = [txt_record(60, 50)]         # 62 bytes
        additionals = [txt_record(60, 20)]         # 32 bytes
        upstream = self.add_upstream(
            lambda q: response_for(q, answers=answers, authorities=authorities,
                                   additionals=additionals))
        cache = DNSCache(upstream.address, clock=self.clock)
        result = cache.resolve(edns_query(7, b"x.example", 512))
        txid, flags, _, qwire, (an, ns, ar) = parse_wire(result)
        self.assertEqual(txid, 7)
        self.assertTrue(flags & 0x0200)
        # budget 512-11(OPT)-27(question) leaves room for exactly 2 answers
        self.assertEqual((len(an), len(ns), len(ar)), (2, 0, 1))
        self.assertEqual(b"".join(r[3] for r in an), b"".join(answers[:2]))
        self.assertEqual(len(result), 27 + 2 * 212 + 11)
        self.assertEqual(result[-11:], OPT_512)
        self.assertEqual(qwire, b"\x01x\x07example\x00" + struct.pack("!HH", 1, 1))

    def test_cap_that_fits_no_answer_record_still_returns_valid_message(self):
        upstream = self.add_upstream(
            lambda q: response_for(q, answers=[txt_record(60, 600)]))
        cache = DNSCache(upstream.address, clock=self.clock)
        result = cache.resolve(edns_query(8, b"y.example", 512))
        _, flags, _, qwire, (an, ns, ar) = parse_wire(result)
        self.assertTrue(flags & 0x0200)
        self.assertEqual((len(an), len(ns), len(ar)), (0, 0, 1))
        self.assertEqual(ar[0][0:2], (TYPE_OPT, 512))
        self.assertEqual(qwire, b"\x01y\x07example\x00" + struct.pack("!HH", 1, 1))
        self.assertEqual(len(result), 27 + 11)


class QueryValidationTest(CacheTestCase):
    def test_invalid_edns_queries_rejected_before_network(self):
        upstream = self.add_upstream(lambda q: response_for(q, answers=[a_record(60)]))
        cache = DNSCache(upstream.address, clock=self.clock)
        good = edns_query(1, b"www.example", 512)
        versioned = bytearray(good)
        versioned[-6:-2] = struct.pack("!I", 1 << 16)  # EDNS version 1
        two_opts = good[:10] + b"\x00\x02" + good[12:] + OPT_512
        bad_owner = good[:-11] + b"\x03www\x00" + struct.pack("!HHIH", TYPE_OPT, 512, 0, 0)
        with_options = (good[:-11] + b"\x00"
                        + struct.pack("!HHIH", TYPE_OPT, 512, 0, 4) + b"\x00\x01\x00\x02")
        length_mismatch = (good[:-11] + b"\x00"
                           + struct.pack("!HHIH", TYPE_OPT, 512, 0, 4) + b"\x00\x01")
        non_opt = good[:-11] + a_record(60)
        too_big = edns_query(1, b"www.example", 4097)
        cases = {"version": bytes(versioned), "two OPTs": two_opts,
                 "non-root owner": bad_owner, "non-empty options": with_options,
                 "options length mismatch": length_mismatch,
                 "non-OPT additional": non_opt, "CLASS 4097": too_big}
        for label, bad in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    cache.resolve(bad)
        self.assertEqual(len(upstream.udp_queries), 0)
        self.assertEqual((cache.hits, cache.misses), (0, 0))

    def test_edns_min_max_and_clamped_sizes(self):
        upstream = self.add_upstream(lambda q: response_for(q, answers=[a_record(60)]))
        cache = DNSCache(upstream.address, clock=self.clock)
        for i, size in enumerate((512, 4096, 256)):
            with self.subTest(size=size):
                result = cache.resolve(edns_query(i + 1, b"s%d.example" % size, size))
                _, _, _, _, (_, _, ar) = parse_wire(result)
                self.assertEqual(ar[-1][0], TYPE_OPT)
                self.assertEqual(ar[-1][1], max(512, size))
        self.assertEqual(len(upstream.udp_queries), 3)

    def test_plain_query_delivers_at_512_without_opt(self):
        answers = [txt_record(60, 200)] * 3
        upstream = self.add_upstream(lambda q: response_for(q, answers=answers))
        cache = DNSCache(upstream.address, clock=self.clock)
        result = cache.resolve(edns_query(9, b"x.example"))  # legacy, no OPT
        txid, flags, _, _, (an, ns, ar) = parse_wire(result)
        self.assertEqual(txid, 9)
        self.assertTrue(flags & 0x0200)
        self.assertLessEqual(len(result), 512)
        self.assertEqual((len(an), len(ns), len(ar)), (2, 0, 0))
        # the upstream probe still carries OPT CLASS 4096
        self.assertEqual(upstream.udp_queries[0][-11:], OPT_4096)

    def test_plain_query_small_response_complete(self):
        upstream = self.add_upstream(lambda q: response_for(q, answers=[a_record(60)]))
        cache = DNSCache(upstream.address, clock=self.clock)
        result = cache.resolve(edns_query(1, b"small.example"))
        _, flags, _, _, (an, _, ar) = parse_wire(result)
        self.assertFalse(flags & 0x0200)
        self.assertEqual((len(an), len(ar)), (1, 0))

    def test_rd_bit_of_caller_is_preserved(self):
        upstream = self.add_upstream(lambda q: response_for(q, answers=[a_record(60)]))
        cache = DNSCache(upstream.address, clock=self.clock)
        result = cache.resolve(edns_query(1, b"rd.example", 512, rd=False))
        _, flags, _, _, _ = parse_wire(result)
        self.assertFalse(flags & 0x0100)


class TcpFallbackTest(CacheTestCase):
    def test_udp_without_tc_never_touches_tcp(self):
        upstream = self.add_upstream(
            lambda q: response_for(q, answers=[a_record(60)]),
            lambda q: tcp_frame(response_for(q)))
        cache = DNSCache(upstream.address, clock=self.clock)
        cache.resolve(edns_query(1, b"plain.example", 512))
        self.assertEqual(upstream.tcp_queries, [])

    def test_fragmented_tcp_response_is_reassembled(self):
        answers = [txt_record(120, 120), txt_record(120, 120)]
        upstream = self.add_upstream(lambda q: response_for(q, tc=True),
                                     lambda q: tcp_frame(response_for(q, answers=answers)),
                                     tcp_fragment=3)
        cache = DNSCache(upstream.address, clock=self.clock)
        result = cache.resolve(edns_query(1, b"frag.example", 4096))
        _, flags, _, _, (an, _, _) = parse_wire(result)
        self.assertFalse(flags & 0x0200)
        self.assertEqual(len(an), 2)
        self.assertEqual(b"".join(r[3] for r in an), b"".join(answers))

    def test_short_tcp_frame_is_rejected(self):
        upstream = self.add_upstream(
            lambda q: response_for(q, tc=True),
            lambda q: struct.pack("!H", 100) + b"\x00" * 50)
        cache = DNSCache(upstream.address, clock=self.clock)
        with self.assertRaises(ValueError):
            cache.resolve(edns_query(1, b"short.example", 512))
        self.assertEqual((cache.hits, cache.misses), (0, 1))

    def test_zero_length_tcp_frame_is_rejected(self):
        upstream = self.add_upstream(lambda q: response_for(q, tc=True),
                                     lambda q: b"\x00\x00")
        cache = DNSCache(upstream.address, clock=self.clock)
        with self.assertRaises(ValueError):
            cache.resolve(edns_query(1, b"zero.example", 512))

    def test_still_truncated_tcp_response_is_rejected(self):
        upstream = self.add_upstream(
            lambda q: response_for(q, tc=True),
            lambda q: tcp_frame(response_for(q, tc=True)))
        cache = DNSCache(upstream.address, clock=self.clock)
        with self.assertRaises(ValueError):
            cache.resolve(edns_query(1, b"tc.example", 512))
        # the truncated UDP packet was neither delivered nor cached: with a
        # healthy upstream the same question is fetched afresh
        upstream.udp_handler = lambda q: response_for(q, answers=[a_record(60)])
        result = cache.resolve(edns_query(2, b"tc.example", 512))
        _, _, _, _, (an, _, _) = parse_wire(result)
        self.assertEqual(len(an), 1)
        self.assertEqual(len(upstream.udp_queries), 2)
        self.assertEqual((cache.hits, cache.misses), (0, 2))


class UpstreamValidationTest(CacheTestCase):
    def test_mismatched_upstream_responses_are_rejected_and_not_cached(self):
        def wrong_id(response):
            return bytes([response[0] ^ 0xFF]) + response[1:]

        def wrong_name(response):
            return response[:13] + b"v" + response[14:]  # www -> vww

        def wrong_qtype(response):
            q_end = qend_of(response)
            return response[:q_end - 4] + struct.pack("!H", 2) + response[q_end - 2:]

        def wrong_opcode(response):
            return response[:2] + bytes([response[2] | 0x08]) + response[3:]

        def qr_cleared(response):
            return response[:2] + bytes([response[2] & 0x7F]) + response[3:]

        cases = {"id": wrong_id, "name": wrong_name, "qtype": wrong_qtype,
                 "opcode": wrong_opcode, "qr": qr_cleared}
        for label, mutate in cases.items():
            with self.subTest(case=label):
                def udp_handler(query, mutate=mutate):
                    return mutate(response_for(query, answers=[a_record(60)]))

                upstream = self.add_upstream(udp_handler)
                cache = DNSCache(upstream.address, clock=self.clock)
                with self.assertRaises(ValueError):
                    cache.resolve(edns_query(1, b"www.example", 512))
                upstream.udp_handler = lambda q: response_for(q, answers=[a_record(60)])
                result = cache.resolve(edns_query(2, b"www.example", 512))
                _, _, _, _, (an, _, _) = parse_wire(result)
                self.assertEqual(len(an), 1)
                self.assertEqual(len(upstream.udp_queries), 2)
                self.assertEqual((cache.hits, cache.misses), (0, 2))

    def test_udp_timeout_propagates_and_cache_stays_clean(self):
        upstream = self.add_upstream(lambda q: None)
        cache = DNSCache(upstream.address, clock=self.clock, timeout=0.2)
        with self.assertRaises(socket.timeout):
            cache.resolve(edns_query(1, b"slow.example", 512))
        upstream.udp_handler = lambda q: response_for(q, answers=[a_record(60)])
        result = cache.resolve(edns_query(2, b"slow.example", 512))
        _, _, _, _, (an, _, _) = parse_wire(result)
        self.assertEqual(len(an), 1)
        self.assertEqual(len(upstream.udp_queries), 2)

    def test_tcp_timeout_propagates(self):
        upstream = self.add_upstream(lambda q: response_for(q, tc=True),
                                     lambda q: None)  # TCP peer stays silent
        cache = DNSCache(upstream.address, clock=self.clock, timeout=0.2)
        with self.assertRaises(socket.timeout):
            cache.resolve(edns_query(1, b"silent.example", 512))
        self.assertEqual(len(upstream.tcp_queries), 1)


class CapacityTest(CacheTestCase):
    def test_default_capacity_is_16_and_byte_budget_is_64kib(self):
        upstream = self.add_upstream()
        self.assertEqual(DNSCache(upstream.address).capacity, 16)
        self.assertEqual(DNSCache.MAX_TOTAL_BYTES, 64 * 1024)

    def test_entry_limit_evicts_earliest_expiring_entry(self):
        ttls = {b"a.example": 5, b"b.example": 100, b"c.example": 50, b"d.example": 80}

        def udp_handler(query):
            _, name = _name_end(query, 12)
            return response_for(query, answers=[a_record(ttls[name])])

        upstream = self.add_upstream(udp_handler)
        cache = DNSCache(upstream.address, capacity=3, clock=self.clock)
        for i, name in enumerate((b"a.example", b"b.example", b"c.example")):
            cache.resolve(edns_query(i + 1, name, 512))
        cache.resolve(edns_query(4, b"d.example", 512))  # evicts a (expires first)
        self.assertEqual(len(upstream.udp_queries), 4)
        for i, name in enumerate((b"b.example", b"c.example", b"d.example"), 5):
            cache.resolve(edns_query(i, name, 512))
        self.assertEqual(len(upstream.udp_queries), 4)  # b, c, d still cached
        cache.resolve(edns_query(8, b"a.example", 512))
        self.assertEqual(len(upstream.udp_queries), 5)  # a was evicted

    def test_byte_budget_evicts_earliest_expiring_entries(self):
        names = [b"n%02d.example" % i for i in range(10)]

        def udp_handler(query):
            return response_for(query, answers=[txt_record(100, 6959)])

        upstream = self.add_upstream(udp_handler)
        sample = response_for(edns_query(0, names[0], 512), answers=[txt_record(100, 6959)])
        self.assertEqual(len(sample), 7000)  # 9 x 7000 <= 65536 < 10 x 7000
        cache = DNSCache(upstream.address, clock=self.clock)  # default capacity 16
        for i, name in enumerate(names):
            cache.resolve(edns_query(i + 1, name, 512))
        self.assertEqual(len(upstream.udp_queries), 10)
        for i, name in enumerate(names[1:], 11):
            cache.resolve(edns_query(i, name, 512))
        self.assertEqual(len(upstream.udp_queries), 10)  # 9 newest still cached
        cache.resolve(edns_query(20, names[0], 512))
        self.assertEqual(len(upstream.udp_queries), 11)  # oldest evicted by bytes

    def test_replacement_subtracts_old_bytes_before_counting_new(self):
        plans = {b"a.example": {"ttl": 5, "size": 29961},    # 30000 bytes
                 b"b.example": {"ttl": 100, "size": 29961},  # 30000 bytes
                 b"c.example": {"ttl": 100, "size": 19961}}  # 20000 bytes

        def udp_handler(query):
            _, name = _name_end(query, 12)
            plan = plans[name]
            return response_for(query, answers=[txt_record(plan["ttl"], plan["size"])])

        upstream = self.add_upstream(udp_handler)
        probe = response_for(edns_query(0, b"a.example", 512), answers=[txt_record(5, 29961)])
        self.assertEqual(len(probe), 30000)
        cache = DNSCache(upstream.address, clock=self.clock)
        cache.resolve(edns_query(1, b"a.example", 512))  # 30000, ttl 5
        cache.resolve(edns_query(2, b"b.example", 512))  # 30000, ttl 100 -> 60000
        self.clock.value += 6                            # a.example expires
        plans[b"a.example"] = {"ttl": 200, "size": 39961}  # replacement: 40000 bytes
        cache.resolve(edns_query(3, b"a.example", 512))  # 30000+40000>64KiB -> evicts b
        cache.resolve(edns_query(4, b"c.example", 512))  # 40000+20000<=64KiB -> cached
        self.assertEqual(len(upstream.udp_queries), 4)
        cache.resolve(edns_query(5, b"a.example", 512))  # hit
        cache.resolve(edns_query(6, b"c.example", 512))  # hit
        self.assertEqual(len(upstream.udp_queries), 4)
        cache.resolve(edns_query(7, b"b.example", 512))  # evicted -> refetch
        self.assertEqual(len(upstream.udp_queries), 5)

    def test_response_larger_than_byte_budget_is_not_cached(self):
        def udp_handler(query):
            _, name = _name_end(query, 12)
            if name == b"big.example":
                return response_for(query, answers=[txt_record(60, 200)])
            return response_for(query, answers=[a_record(60)])

        upstream = self.add_upstream(udp_handler)
        with mock.patch.object(DNSCache, "MAX_TOTAL_BYTES", 200):
            cache = DNSCache(upstream.address, clock=self.clock)
            cache.resolve(edns_query(1, b"big.example", 512))   # 241 bytes > 200
            cache.resolve(edns_query(2, b"big.example", 512))
            cache.resolve(edns_query(3, b"tiny.example", 512))  # 46 bytes <= 200
            cache.resolve(edns_query(4, b"tiny.example", 512))
        self.assertEqual(len(upstream.udp_queries), 3)
        self.assertEqual((cache.hits, cache.misses), (1, 3))


if __name__ == "__main__":
    unittest.main()
