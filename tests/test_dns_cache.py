import socket
import struct
import threading
import unittest
from dns_cache import DNSCache, _name_end


def query(txid=1, name=b"cache.example"):
    qname = b"".join(bytes([len(x)]) + x for x in name.split(b".")) + b"\0"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def answer(q, ttl):
    end = 12
    while q[end]: end += q[end] + 1
    end += 5
    return q[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + q[12:end] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + b"\x01\x02\x03\x04"


class FakeClock:
    value = 100.0
    def __call__(self): return self.value


class DNSCacheTest(unittest.TestCase):
    def setUp(self):
        self.upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.upstream.bind(("127.0.0.1", 0))
        self.count = 0; self.ttl = 5; self.stop = threading.Event()
        def respond():
            while not self.stop.is_set():
                self.upstream.settimeout(.05)
                try: packet, address = self.upstream.recvfrom(512)
                except socket.timeout: continue
                self.count += 1; self.upstream.sendto(answer(packet, self.ttl), address)
        self.thread = threading.Thread(target=respond); self.thread.start(); self.addCleanup(self.close)
        self.clock = FakeClock(); self.cache = DNSCache(self.upstream.getsockname(), clock=self.clock, capacity=2)

    def close(self):
        self.stop.set(); self.thread.join(); self.upstream.close()

    def test_wire_cache_rewrites_id_ages_ttl_and_expires(self):
        first = self.cache.resolve(query(11)); second = self.cache.resolve(query(22, b"CACHE.EXAMPLE"))
        self.assertEqual((first[:2], second[:2]), (b"\x00\x0b", b"\x00\x16")); self.assertEqual(self.count, 1)
        self.assertIn(b"CACHE", second)
        self.clock.value += 2.2; aged = self.cache.resolve(query(33))
        self.assertEqual(struct.unpack_from("!I", aged, len(aged)-10)[0], 3)
        self.clock.value += 3; self.cache.resolve(query(44))
        self.assertEqual((self.count, self.cache.hits, self.cache.misses), (2, 2, 2))

    def test_capacity_evicts_old_entry(self):
        for i, name in enumerate((b"a.example", b"b.example", b"c.example", b"a.example")):
            self.cache.resolve(query(i, name))
        self.assertEqual(self.count, 4)

    def test_zero_ttl_response_is_not_cached(self):
        self.ttl = 0
        self.cache.resolve(query(1)); self.cache.resolve(query(2))
        self.assertEqual(self.count, 2)

    def test_bad_question_and_pointer_loop_rejected(self):
        with self.assertRaises(ValueError): self.cache.resolve(b"\0" * 12)
        with self.assertRaises(ValueError): _name_end(b"\xc0\x00", 0)
        self.assertEqual(self.count, 0)
