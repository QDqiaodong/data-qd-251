"""Managed-mode tests: coalesced misses, route rolling, drain, cancellation.

Everything runs against scripted UDP+TCP fixtures on 127.0.0.1; no public
network, no sleeps.  Thread rendezvous uses Events, and all observations
are made through submit()/resolve()/work_counts()/the drain credential.
"""
import socket
import struct
import threading
import unittest
from concurrent.futures import CancelledError

from dns_cache import DNSCache, DNSBusyError, _name_end
from test_dns_cache_edns import CacheTestCase, OPT_4096, parse_wire

TYPE_A = 1


def make_query(txid, name, qtype=TYPE_A, rd=True, udp_size=None):
    labels = b"".join(bytes([len(x)]) + x for x in name.split(b".")) + b"\0"
    head = struct.pack("!HHHHHH", txid, 0x0100 if rd else 0, 1, 0, 0,
                       udp_size is not None)
    q = head + labels + struct.pack("!HH", qtype, 1)
    if udp_size is not None:
        q += b"\x00" + struct.pack("!HHIH", 41, udp_size, 0, 0)
    return q


def question_of(packet):
    pos, name = _name_end(packet, 12)
    qtype, qclass = struct.unpack_from("!HH", packet, pos)
    return name, qtype, qclass


def q_end(packet):
    pos, _ = _name_end(packet, 12)
    return pos + 4


def a_record(ip, ttl=60):
    return b"\xc0\x0c" + struct.pack("!HHIH", TYPE_A, 1, ttl, 4) + ip


def answer_for(packet, ip, ttl=60, tc=False, rcode=0):
    end = q_end(packet)
    if tc:
        flags, an = 0x8180 | 0x0200 | rcode, 0
        answers = b""
    else:
        flags, an, answers = 0x8180 | rcode, 1, a_record(ip, ttl)
    return (packet[:2] + struct.pack("!HHHHH", flags, 1, an, 0, 0)
            + packet[12:end] + answers)


class RoutingUpstream:
    """Scripted UDP+TCP server on one loopback port (uses FakeUpstream)."""

    def __init__(self, owner, ip):
        self.ip = ip
        self.udp_handler = lambda q: answer_for(q, ip)
        self.tcp_handler = None
        self.tcp_fragment = None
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
        owner.addCleanup(self.close)
        for target in (self._udp_loop, self._tcp_loop):
            threading.Thread(target=target, daemon=True).start()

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
            response = self.udp_handler(packet)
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
            conn.settimeout(3.0)
            prefix = b""
            while len(prefix) < 2:
                chunk = conn.recv(2 - len(prefix))
                if not chunk:
                    conn.close()
                    return
                prefix += chunk
            (length,) = struct.unpack("!H", prefix)
            message = b""
            while len(message) < length:
                chunk = conn.recv(length - len(message))
                if not chunk:
                    conn.close()
                    return
                message += chunk
            self.tcp_queries.append(message)
            if self.tcp_handler is not None:
                self.tcp_handler(message, conn, self)
                return
            response = answer_for(message, self.ip)
            conn.sendall(struct.pack("!H", len(response)) + response)
            conn.close()
        except OSError:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        for conn in self._held:
            try:
                conn.close()
            except OSError:
                pass
        self.udp.close()
        self.tcp.close()


class ManagedTestCase(CacheTestCase):
    def setUp(self):
        super().setUp()
        self.clock.value = 0.0
        self.busy_errors = 0

    def make_cache(self, **kwargs):
        kwargs.setdefault("max_active", 2)
        kwargs.setdefault("max_pending", 8)
        kwargs.setdefault("timeout", 0.2)
        return DNSCache(self.old.address, clock=self.clock, **kwargs)

    def add_pair(self):
        self.old = RoutingUpstream(self, b"\x0a\x00\x00\x01")
        self.new = RoutingUpstream(self, b"\x0a\x00\x00\x02")


class ConstructionTest(ManagedTestCase):
    def setUp(self):
        super().setUp()
        self.add_pair()

    def test_plain_mode_unchanged_and_managed_only_knobs(self):
        cache = DNSCache(self.old.address, capacity=2, clock=self.clock, timeout=0.2)
        self.assertFalse(cache._managed)
        with self.assertRaises(RuntimeError):
            cache.submit(make_query(1, b"x.test"))
        with self.assertRaises(RuntimeError):
            cache.replace_routes(self.old.address, {})
        with self.assertRaises(RuntimeError):
            cache.close()
        self.assertIsInstance(cache.resolve(make_query(1, b"x.test")), (bytes, bytearray))

    def test_managed_bounds(self):
        for bad in (0, 17, True, 2.0, "2"):
            with self.subTest(max_active=bad), self.assertRaises(ValueError):
                DNSCache(self.old.address, max_active=bad)
        for bad in (-1, 65, True, 1.0):
            with self.subTest(max_pending=bad), self.assertRaises(ValueError):
                DNSCache(self.old.address, max_active=1, max_pending=bad)

    def test_resolve_and_submit_share_scheduling(self):
        cache = self.make_cache(max_active=1)
        self.old.udp_handler = lambda q: answer_for(q, b"\x0a\x00\x00\x01")
        msg = cache.resolve(make_query(7, b"share.test"))
        self.assertEqual(question_of(msg)[0], b"share.test")
        self.assertEqual(len(self.old.udp_queries), 1)
        # resolve() shares the cache with submit(): a hit, with the new ID.
        again = cache.submit(make_query(8, b"SHARE.TEST")).result(2)
        self.assertEqual(again[:2], b"\x00\x08")
        self.assertEqual(question_of(again)[0], b"share.test")
        self.assertEqual(parse_wire(again)[4][0][0][3], parse_wire(msg)[4][0][0][3])
        self.assertEqual(len(self.old.udp_queries), 1)


class CoalescingTest(ManagedTestCase):
    def setUp(self):
        super().setUp()
        self.add_pair()

    def test_identical_misses_share_one_exchange_and_deliver_per_caller(self):
        gate = threading.Event()
        release = threading.Event()

        def udp(query):
            gate.set()
            release.wait(3)
            return answer_for(query, b"\x0a\x00\x00\x01", ttl=90)

        self.old.udp_handler = udp
        cache = self.make_cache(max_active=2)
        first = cache.submit(make_query(0x0101, b"shared.test", udp_size=512))
        self.assertTrue(gate.wait(2))
        second = cache.submit(make_query(0x0202, b"ShArEd.TeSt", udp_size=1400))
        third = cache.submit(make_query(0x0303, b"shared.test"))
        self.assertEqual(cache.work_counts(), (1, 0))
        release.set()
        answers = [r.result(3) for r in (first, second, third)]
        self.assertEqual(len(self.old.udp_queries), 1)
        for txid, answer in zip((0x0101, 0x0202, 0x0303), answers):
            got_id, _, _, _, (_, _, ar) = parse_wire(answer)
            self.assertEqual(got_id, txid)
        self.assertIn(b"ShArEd", answers[1])
        self.assertEqual(parse_wire(answers[0])[4][2][-1][0:2], (41, 512))
        self.assertEqual(parse_wire(answers[1])[4][2][-1][0:2], (41, 1400))
        self.assertEqual(parse_wire(answers[2])[4][2], [])
        # A repeat hit is answered without a new slot and without a new upstream query.
        hit = cache.submit(make_query(0x0404, b"shared.test"))
        self.assertTrue(hit.done())
        self.assertEqual(hit.result(1)[:2], b"\x04\x04")
        self.assertEqual(cache.work_counts(), (0, 0))

    def test_busy_when_pending_full_and_cancel_frees_it(self):
        gate = threading.Event()
        release = threading.Event()

        def slow(query):
            gate.set()
            release.wait(3)
            return answer_for(query, b"\x0a\x00\x00\x01")

        self.old.udp_handler = slow
        cache = self.make_cache(max_active=1, max_pending=1)
        running = cache.submit(make_query(1, b"slow.test"))
        self.assertTrue(gate.wait(2))
        q1 = cache.submit(make_query(2, b"queued.test"))
        with self.assertRaises(DNSBusyError):
            cache.submit(make_query(3, b"extra.test"))
        self.assertTrue(q1.cancel())
        self.assertTrue(q1.cancelled())
        with self.assertRaises(CancelledError):
            q1.result(1)
        # The queued slot is free again.
        q2 = cache.submit(make_query(4, b"extra.test"))
        self.assertEqual(cache.work_counts(), (1, 1))
        release.set()
        running.result(3)
        q2.result(3)
        self.assertEqual(len(self.old.udp_queries), 2)  # slow + the newly queued one
        self.assertEqual(cache.work_counts(), (0, 0))

    def test_last_cancelled_pending_exchange_never_goes_upstream(self):
        gate = threading.Event()
        release = threading.Event()

        def slow(query):
            gate.set()
            release.wait(3)
            return answer_for(query, b"\x0a\x00\x00\x01")

        self.old.udp_handler = slow
        cache = self.make_cache(max_active=1, max_pending=2)
        running = cache.submit(make_query(1, b"slow.test"))
        self.assertTrue(gate.wait(2))
        waiting = cache.submit(make_query(2, b"never.test"))
        self.assertEqual(cache.work_counts(), (1, 1))
        self.assertTrue(waiting.cancel())
        # The queue slot is released at once, and the exchange never starts.
        self.assertEqual(cache.work_counts(), (1, 0))
        replacement = cache.submit(make_query(3, b"replacement.test"))
        release.set()
        running.result(3)
        replacement.result(3)
        names = {question_of(packet)[0] for packet in self.old.udp_queries}
        self.assertNotIn(b"never.test", names)
        self.assertIn(b"replacement.test", names)

    def test_local_timeout_does_not_cancel(self):
        release = threading.Event()

        def slow(query):
            release.wait(3)
            return answer_for(query, b"\x0a\x00\x00\x01")

        self.old.udp_handler = slow
        cache = self.make_cache()
        request = cache.submit(make_query(1, b"late.test"))
        with self.assertRaises(TimeoutError):
            request.result(0.01)
        self.assertFalse(request.done())
        release.set()
        self.assertEqual(request.result(3)[:2], b"\x00\x01")

    def test_undelivered_caller_budget(self):
        release = threading.Event()

        def slow(query):
            release.wait(5)
            return answer_for(query, b"\x0a\x00\x00\x01")

        self.old.udp_handler = slow
        # max_pending=64 distinct questions; each caller holds one slot,
        # and repeated questions coalesce without taking another.
        cache = self.make_cache(max_active=1, max_pending=64)
        requests = []
        with self.assertRaises(DNSBusyError):
            for i in range(300):
                requests.append(cache.submit(make_query(i, b"n%d.test" % (i % 64))))
        self.assertEqual(len(requests), 128)
        # A caller that cancels returns its slot to the budget.
        self.assertTrue(requests[0].cancel())
        replacement = cache.submit(make_query(999, b"n0.test"))
        self.assertTrue(replacement.done() is False)
        release.set()
        for request in requests[1:]:
            request.result(3)
        replacement.result(3)
        cache.close()


class RouteSelectionTest(ManagedTestCase):
    def setUp(self):
        super().setUp()
        self.add_pair()

    def test_longest_suffix_case_and_trailing_dot_and_label_boundary(self):
        default, zones = self.old.address, {
            "example.test": self.new.address,
            "blue.example.test": self.old.address,
        }
        cache = self.make_cache(max_active=4)
        cache.replace_routes(default, zones)
        probes = {
            b"host.example.test": self.new,   # suffix rule
            b"host.blue.example.test": self.old,  # longer, more specific
            b"blue.example.test": self.old,   # the suffix itself matches
            b"notblue.example.test": self.new,  # label boundary, not a suffix match
            b"unrelated.test": self.old,      # falls back to default
        }
        for name, upstream in probes.items():
            before = (len(self.old.udp_queries), len(self.new.udp_queries))
            msg = cache.submit(make_query(1, name)).result(3)
            self.assertEqual(question_of(msg)[0], name)
            after = (len(self.old.udp_queries), len(self.new.udp_queries))
            self.assertEqual(after[0] - before[0] + after[1] - before[1], 1, name)
            expected = b"\x0a\x00\x00\x01" if upstream is self.old else b"\x0a\x00\x00\x02"
            self.assertEqual(parse_wire(msg)[4][0][0][3][-4:], expected, name)

    def test_validation_rejects_and_keeps_table(self):
        cache = self.make_cache()
        cache.replace_routes(self.old.address, {"good.test": self.new.address})
        cases = [
            (self.old.address, {"bad.test": self.new.address, "BAD.test.": self.old.address}),
            (self.old.address, {"bad.test": ("999.1.1.1", 53)}),
            (self.old.address, {"bad.test": ("127.0.0.1", 70000)}),
            (self.old.address, {"x..test": self.new.address}),
            (("not-an-ip", 53), {}),
        ]
        for default, zones in cases:
            with self.subTest(zones=zones), self.assertRaises(ValueError):
                cache.replace_routes(default, zones)
        # The old table still routes good.test to the new upstream.
        msg = cache.submit(make_query(1, b"good.test")).result(3)
        self.assertEqual(parse_wire(msg)[4][0][0][3][-4:], b"\x0a\x00\x00\x02")
        with self.assertRaises(ValueError):
            cache.replace_routes(self.old.address,
                                 {"z%d.test" % i: self.new.address for i in range(33)})


if __name__ == "__main__":
    unittest.main()


# ----------------------------------------------------------------------
# End-to-end acceptance scenarios over real loopback sockets.
# ----------------------------------------------------------------------

def cname_reply(packet, prefix, suffix, ttl, address=None, addr_ttl=60):
    """CNAME from QNAME to prefix.suffix, optionally with its A record."""
    target = bytes([len(prefix)]) + prefix + b"".join(
        bytes([len(label)]) + label for label in suffix.split(b".")) + b"\x00"
    answers = [b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, ttl, len(target)) + target]
    if address is not None:
        answers.append(target + struct.pack("!HHIH", TYPE_A, 1, addr_ttl, 4) + address)
    end = q_end(packet)
    return (packet[:2] + struct.pack("!HHHHH", 0x8180, 1, len(answers), 0, 0)
            + packet[12:end] + b"".join(answers))


class ScenarioOneTest(ManagedTestCase):
    """Rolling switch with a live TCP fallback and mixed coalesced callers."""

    def setUp(self):
        super().setUp()
        self.add_pair()
        self.partial = threading.Event()
        self.release = threading.Event()
        self.old_tcp_answered = []
        self.old.udp_handler = self._old_udp
        self.old.tcp_handler = self._old_tcp

    def _old_udp(self, query):
        if question_of(query)[0] == b"live.blue.test":
            return answer_for(query, b"", tc=True)
        return answer_for(query, b"\x0a\x00\x00\x01")

    def _old_tcp(self, query, conn, upstream):
        upstream._held.append(conn)
        response = answer_for(query, b"\x0a\x00\x00\x01", ttl=60)
        framed = struct.pack("!H", len(response)) + response
        conn.sendall(framed[:7])          # partial frame: header + 5 bytes
        self.partial.set()
        self.release.wait(5)
        try:
            conn.sendall(framed[7:])
            self.old_tcp_answered.append(query)
        finally:
            conn.close()

    def test_rolling_switch_drains_old_tcp_and_serves_new_route(self):
        cache = self.make_cache(max_active=1, max_pending=2)
        cache.replace_routes(self.old.address, {"blue.test": self.old.address})
        self.new_gate = threading.Event()
        self.new_release = threading.Event()

        def new_udp(query):
            if question_of(query)[0] == b"queued.blue.test":
                self.new_gate.set()
                self.new_release.wait(5)
            return answer_for(query, b"\x0a\x00\x00\x02")

        self.new.udp_handler = new_udp

        # A cached fact on the rule about to be retired, and one on the
        # default rule that survives the switch.
        cache.submit(make_query(1, b"cached.blue.test")).result(3)
        cache.submit(make_query(2, b"keep.other.test")).result(3)
        old_udp_after_seed = len(self.old.udp_queries)

        live_a = cache.submit(make_query(0x1001, b"live.blue.test"))
        self.assertTrue(self.partial.wait(3))
        # The live exchange is now in TCP fallback and holds the only slot.
        live_b = cache.submit(make_query(0x2002, b"LIVE.BLUE.TEST", udp_size=1232))
        live_c = cache.submit(make_query(0x3003, b"live.blue.test", udp_size=4096))
        self.assertEqual(cache.work_counts(), (1, 0))

        queued = cache.submit(make_query(4, b"queued.blue.test"))
        doomed = cache.submit(make_query(5, b"cancel.blue.test"))
        self.assertEqual(cache.work_counts(), (1, 2))
        with self.assertRaises(DNSBusyError):
            cache.submit(make_query(6, b"overflow.blue.test"))
        self.assertTrue(doomed.cancel())
        self.assertEqual(cache.work_counts(), (1, 1))

        route_drain = cache.replace_routes(self.old.address, {"blue.test": self.new.address})
        self.assertFalse(route_drain.done())
        # New live.blue.test queues behind queued.blue.test.
        live_new = cache.submit(make_query(7, b"live.blue.test"))
        self.assertEqual(cache.work_counts(), (1, 2))

        # The old TCP exchange completes; only cancelled caller is dropped.
        self.release.set()
        answers = [live_a.result(4), live_b.result(4), live_c.result(4)]
        for (txid, msg) in zip((0x1001, 0x2002, 0x3003), answers):
            self.assertEqual(parse_wire(msg)[0], txid)
            self.assertEqual(parse_wire(msg)[4][0][0][3][-4:], b"\x0a\x00\x00\x01")
        self.assertIn(b"LIVE", answers[1])
        with self.assertRaises(CancelledError):
            doomed.result(1)
        # Exactly one old TCP exchange ran, and it carried the first caller's ID.
        self.assertEqual(len(self.old.tcp_queries), 1)
        self.assertEqual(question_of(self.old.tcp_queries[0])[0], b"live.blue.test")
        self.assertEqual(self.old.tcp_queries[0][-11:], OPT_4096)
        # The queued and new requests now run on the new upstream, in
        # first-wait order: queued.blue.test starts before live.blue.test.
        self.assertTrue(self.new_gate.wait(3))
        self.assertEqual(cache.work_counts(), (1, 1))
        self.new_release.set()
        queued_msg = queued.result(4)
        live_new_msg = live_new.result(4)
        self.assertEqual(parse_wire(queued_msg)[4][0][0][3][-4:], b"\x0a\x00\x00\x02")
        self.assertEqual(parse_wire(live_new_msg)[4][0][0][3][-4:], b"\x0a\x00\x00\x02")
        names = [question_of(packet)[0] for packet in self.new.udp_queries]
        self.assertEqual(names[:2], [b"queued.blue.test", b"live.blue.test"])
        self.assertTrue(route_drain.done())
        route_drain.result(1)

        # The retired rule's cached fact must not answer after the switch.
        before = len(self.new.udp_queries)
        switched = cache.submit(make_query(8, b"cached.blue.test")).result(4)
        self.assertEqual(parse_wire(switched)[4][0][0][3][-4:], b"\x0a\x00\x00\x02")
        self.assertEqual(len(self.new.udp_queries), before + 1)
        # The unchanged default rule still hits its cache, even with the
        # queue and upstreams busy elsewhere.
        old_udp = len(self.old.udp_queries)
        kept = cache.submit(make_query(9, b"keep.other.test"))
        self.assertTrue(kept.done())
        self.assertEqual(parse_wire(kept.result(1))[4][0][0][3][-4:], b"\x0a\x00\x00\x01")
        self.assertEqual(len(self.old.udp_queries), old_udp)
        cache.close()


class ScenarioTwoTest(ManagedTestCase):
    """Two slots; a retired TCP exchange fails and frees the queue."""

    def setUp(self):
        super().setUp()
        self.add_pair()
        self.partial = threading.Event()
        self.fail = threading.Event()
        self.keeper_seen = threading.Event()
        self.keeper_release = threading.Event()
        self.old_udp_handler = None
        self.old.udp_handler = self._old_udp
        self.old.tcp_handler = self._old_tcp

    def _old_udp(self, query):
        name = question_of(query)[0]
        if name.endswith(b"blue.test"):
            return answer_for(query, b"", tc=True)
        if name == b"keeper.test":
            self.keeper_seen.set()
            self.keeper_release.wait(5)
        return answer_for(query, b"\x0a\x00\x00\x01")

    def _old_tcp(self, query, conn, upstream):
        upstream._held.append(conn)
        response = answer_for(query, b"\x0a\x00\x00\x01")
        framed = struct.pack("!H", len(response)) + response
        conn.sendall(framed[:7])
        self.partial.set()
        self.fail.wait(5)
        conn.close()   # a short frame: the cache must reject the read

    def test_retired_failure_completes_drain_and_advances_queue(self):
        cache = self.make_cache(max_active=2, max_pending=2)
        cache.replace_routes(self.old.address,
                             {"blue.test": self.old.address,
                              "keeper.test": self.old.address})
        retired = cache.submit(make_query(1, b"blue.test"))
        self.assertTrue(self.partial.wait(3))
        # A retained rule (same address, unchanged authoritative suffix)
        # runs a second exchange on the other slot.
        keeper = cache.submit(make_query(2, b"keeper.test"))
        self.assertTrue(self.keeper_seen.wait(3))
        self.assertEqual(cache.work_counts(), (2, 0))
        first_wait = cache.submit(make_query(3, b"waiting.blue.test"))
        second_wait = cache.submit(make_query(4, b"waiting2.blue.test"))
        self.assertEqual(cache.work_counts(), (2, 2))
        # A third distinct question has no queue room.
        with self.assertRaises(DNSBusyError):
            cache.submit(make_query(5, b"overflow.blue.test"))

        drain = cache.replace_routes(self.new.address,
                                     {"blue.test": self.new.address,
                                      "keeper.test": self.old.address})
        self.assertFalse(drain.done())
        self.assertTrue(retired.cancel())
        with self.assertRaises(CancelledError):
            retired.result(1)
        # Cancelling the last caller of a started exchange does not end
        # its slot or the drain; only its socket cleanup does.
        self.assertFalse(drain.done())
        self.assertEqual(cache.work_counts(), (2, 2))
        self.fail.set()
        drain.result(4)
        self.assertTrue(drain.done())
        # The retired exchange ran exactly once and failed as a cancel.
        self.assertEqual(len(self.old.tcp_queries), 1)
        self.assertEqual(question_of(self.old.tcp_queries[0])[0], b"blue.test")
        self.keeper_release.set()
        keeper.result(4)
        # The waiting requests advance on the new table, the second slot
        # became free even though keeper's exchange is still live.
        self.assertEqual(parse_wire(first_wait.result(4))[4][0][0][3][-4:],
                         b"\x0a\x00\x00\x02")
        self.assertEqual(parse_wire(second_wait.result(4))[4][0][0][3][-4:],
                         b"\x0a\x00\x00\x02")
        # A fresh same-name query on the new rule reaches the new upstream.
        fresh = cache.submit(make_query(6, b"blue.test")).result(4)
        self.assertEqual(parse_wire(fresh)[4][0][0][3][-4:], b"\x0a\x00\x00\x02")
        cache.close()


class ScenarioThreeTest(ManagedTestCase):
    """Alias backfill serves a queued terminal query without upstream work."""

    def setUp(self):
        super().setUp()
        self.add_pair()

    def test_alias_backfills_queued_terminal_and_scope_moves_with_rule(self):
        alias_seen = threading.Event()
        alias_release = threading.Event()

        def udp(query):
            if question_of(query)[0] == b"tree.test":
                alias_seen.set()
                alias_release.wait(5)
                return cname_reply(query, b"edge", b"tree.test", 30, b"\x0a\x00\x00\x07")
            return answer_for(query, b"\x0a\x00\x00\x08")

        self.old.udp_handler = udp
        cache = self.make_cache(max_active=1, max_pending=4)
        # The alias exchange is in flight; the direct terminal query queues.
        alias = cache.submit(make_query(1, b"tree.test"))
        self.assertTrue(alias_seen.wait(3))
        terminal = cache.submit(make_query(2, b"edge.tree.test"))
        self.assertEqual(cache.work_counts(), (1, 1))
        alias_release.set()
        alias_msg = alias.result(3)
        terminal_msg = terminal.result(3)
        self.assertEqual(parse_wire(alias_msg)[4][0][-1][3][-4:], b"\x0a\x00\x00\x07")
        self.assertEqual(parse_wire(terminal_msg)[4][0][0][3][-4:], b"\x0a\x00\x00\x07")
        # Only the alias question ever went upstream; the terminal was
        # completed from the shared fact when it reached the head.
        self.assertEqual([question_of(p)[0] for p in self.old.udp_queries],
                         [b"tree.test"])
        self.assertEqual(cache.work_counts(), (0, 0))

        # Move the terminal under a more specific rule that still points
        # at the same address: the direct query must query that rule even
        # though the bytes would be identical, and the unchanged alias
        # still hits its own cache.
        drain = cache.replace_routes(self.old.address,
                                     {"edge.tree.test": self.old.address})
        drain.result(1)
        before = len(self.old.udp_queries)
        direct = cache.submit(make_query(3, b"edge.tree.test")).result(3)
        self.assertEqual(len(self.old.udp_queries), before + 1)
        self.assertEqual(question_of(self.old.udp_queries[-1])[0], b"edge.tree.test")
        self.assertEqual(parse_wire(direct)[4][0][0][3][-4:], b"\x0a\x00\x00\x08")
        before = len(self.old.udp_queries)
        alias_again = cache.submit(make_query(4, b"tree.test")).result(3)
        self.assertEqual(len(self.old.udp_queries), before)  # unchanged-rule hit
        self.assertEqual(parse_wire(alias_again)[4][0][-1][3][-4:], b"\x0a\x00\x00\x07")
        cache.close()


class CacheScopeTest(ManagedTestCase):
    def setUp(self):
        super().setUp()
        self.add_pair()

    def test_facts_never_cross_rules_even_with_shared_address(self):
        cache = self.make_cache(max_active=2)
        cache.replace_routes(self.old.address,
                             {"blue.test": self.old.address, "red.test": self.old.address})
        self.old.udp_handler = lambda q: answer_for(q, b"\x0a\x00\x00\x01")
        cache.submit(make_query(1, b"host.blue.test")).result(3)
        cache.submit(make_query(2, b"host.red.test")).result(3)
        # Both rules hit the same upstream address but hold separate facts.
        self.assertEqual(len(self.old.udp_queries), 2)
        cache.submit(make_query(3, b"host.blue.test")).result(3)
        cache.submit(make_query(4, b"host.red.test")).result(3)
        self.assertEqual(len(self.old.udp_queries), 2)

    def test_removed_then_readded_rule_does_not_resurrect(self):
        cache = self.make_cache(max_active=2)
        cache.replace_routes(self.old.address, {"blue.test": self.old.address})
        cache.submit(make_query(1, b"host.blue.test")).result(3)
        self.assertEqual(len(self.old.udp_queries), 1)
        # Remove the rule: the default (old) now serves blue.test.
        cache.replace_routes(self.old.address, {}).result(1)
        cache.submit(make_query(2, b"host.blue.test")).result(3)
        self.assertEqual(len(self.old.udp_queries), 2)
        # Re-add the same suffix at the same address: the old fact is gone.
        cache.replace_routes(self.old.address, {"blue.test": self.old.address}).result(1)
        cache.submit(make_query(3, b"host.blue.test")).result(3)
        self.assertEqual(len(self.old.udp_queries), 3)

    def test_new_rule_owns_no_prior_facts(self):
        cache = self.make_cache(max_active=2)
        cache.submit(make_query(1, b"host.blue.test")).result(3)  # default rule
        self.assertEqual(len(self.old.udp_queries), 1)
        cache.replace_routes(self.old.address,
                             {"blue.test": self.old.address}).result(1)
        cache.submit(make_query(2, b"host.blue.test")).result(3)
        self.assertEqual(len(self.old.udp_queries), 2)  # new rule: own exchange


class CloseAndDrainTest(ManagedTestCase):
    def setUp(self):
        super().setUp()
        self.add_pair()

    def test_close_waits_for_started_exchanges_and_is_repeatable(self):
        gate = threading.Event()
        release = threading.Event()

        def slow(query):
            gate.set()
            release.wait(5)
            return answer_for(query, b"\x0a\x00\x00\x01")

        self.old.udp_handler = slow
        cache = self.make_cache(max_active=1, max_pending=2)
        running = cache.submit(make_query(1, b"running.test"))
        self.assertTrue(gate.wait(2))
        queued = cache.submit(make_query(2, b"queued.test"))
        closed = threading.Event()
        closer = threading.Thread(target=lambda: (cache.close(), closed.set()))
        closer.start()
        # close() is waiting on the started exchange.
        self.assertFalse(closed.wait(0.1))
        with self.assertRaises(RuntimeError):
            cache.submit(make_query(3, b"rejected.test"))
        with self.assertRaises(RuntimeError):
            cache.replace_routes(self.old.address, {})
        self.old.udp_handler = lambda q: answer_for(q, b"\x0a\x00\x00\x01")
        release.set()
        running.result(3)
        queued.result(3)
        self.assertTrue(closed.wait(3))
        closer.join(3)
        cache.close()   # repeatable, returns immediately

    def test_second_switch_rejected_while_drain_outstanding(self):
        self.partial = threading.Event()
        self.release = threading.Event()

        def udp(query):
            if question_of(query)[0] == b"hold.test":
                return answer_for(query, b"", tc=True)
            return answer_for(query, b"\x0a\x00\x00\x01")

        def tcp(query, conn, upstream):
            upstream._held.append(conn)
            response = answer_for(query, b"\x0a\x00\x00\x01")
            framed = struct.pack("!H", len(response)) + response
            conn.sendall(framed[:7])
            self.partial.set()
            self.release.wait(5)
            try:
                conn.sendall(framed[7:])
            finally:
                conn.close()

        self.old.udp_handler = udp
        self.old.tcp_handler = tcp
        cache = self.make_cache(max_active=2)
        cache.replace_routes(self.old.address, {"hold.test": self.old.address})
        held = cache.submit(make_query(1, b"hold.test"))
        self.assertTrue(self.partial.wait(3))
        drain = cache.replace_routes(self.old.address, {"hold.test": self.new.address})
        self.assertFalse(drain.done())
        with self.assertRaises(RuntimeError):
            cache.replace_routes(self.old.address, {})
        self.release.set()
        held.result(3)
        drain.result(3)
        self.assertTrue(drain.done())
        # Now the table may be replaced again.
        cache.replace_routes(self.old.address, {}).result(1)
        cache.close()


class QueueEdgeTest(ManagedTestCase):
    def setUp(self):
        super().setUp()
        self.add_pair()

    def test_max_pending_zero_still_runs_when_a_slot_is_free(self):
        cache = self.make_cache(max_active=1, max_pending=0)
        # With a free slot the exchange starts at once; no queue place used.
        first = cache.submit(make_query(1, b"one.test"))
        self.assertEqual(cache.work_counts(), (1, 0))
        with self.assertRaises(DNSBusyError):
            cache.submit(make_query(2, b"two.test"))
        first.result(3)

    def test_hit_delivered_while_queue_and_upstreams_full(self):
        gate = threading.Event()
        release = threading.Event()

        def slow(query):
            if question_of(query)[0] == b"warm.test":
                return answer_for(query, b"\x0a\x00\x00\x01")
            gate.set()
            release.wait(5)
            return answer_for(query, b"\x0a\x00\x00\x01")

        self.old.udp_handler = slow
        cache = self.make_cache(max_active=1, max_pending=1)
        cache.submit(make_query(1, b"warm.test")).result(3)
        running = cache.submit(make_query(2, b"slow.test"))
        self.assertTrue(gate.wait(2))
        queued = cache.submit(make_query(3, b"queued.test"))
        with self.assertRaises(DNSBusyError):
            cache.submit(make_query(4, b"overflow.test"))
        # The cached name is still answered immediately, without a slot.
        hit = cache.submit(make_query(5, b"WARM.TEST"))
        self.assertTrue(hit.done())
        self.assertEqual(parse_wire(hit.result(1))[4][0][0][3][-4:], b"\x0a\x00\x00\x01")
        release.set()
        running.result(3)
        queued.result(3)
        cache.close()
