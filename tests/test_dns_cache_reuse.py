"""Cross-answer fact reuse tests for DNSCache (IN A/AAAA).

Everything runs against scripted UDP fixtures on 127.0.0.1; no public
network, no sleeps.  All observations are made through real resolve()
calls: returned wire records, upstream request identities and cache
hit/miss outcomes.  Upstream packets compress CNAME/SOA names against
their own question suffixes to prove the cache decodes and re-encodes
names correctly when reusing facts across answers.
"""
import socket
import struct
import unittest

from dns_cache import DNSCache, _name_end
from test_dns_cache_edns import CacheTestCase

TYPE_A, TYPE_CNAME, TYPE_SOA, TYPE_AAAA = 1, 5, 6, 28

ADDR_V4 = b"\x0a\x00\x00\x01"
ADDR_V4_NEW = b"\x0a\x00\x00\x02"
AAAA_OLD = bytes(range(16))
AAAA_NEW = bytes(range(16, 32))


def make_query(txid, name, qtype=TYPE_A, rd=True, udp_size=None):
    q = struct.pack("!HHHHHH", txid, 0x0100 if rd else 0, 1, 0, 0, udp_size is not None)
    q += b"".join(bytes([len(x)]) + x for x in name.split(b".")) + b"\0"
    q += struct.pack("!HH", qtype, 1)
    if udp_size is not None:
        q += b"\x00" + struct.pack("!HHIH", 41, udp_size, 0, 0)
    return q


def ptr(offset):
    return struct.pack("!H", 0xC000 | offset)


def suffix_offset(query, suffix):
    """Wire offset of a suffix of the query's QNAME (compression target)."""
    pos = 12
    labels = []
    while query[pos]:
        labels.append((pos, query[pos + 1:pos + 1 + query[pos]]))
        pos += 1 + query[pos]
    for i in range(len(labels)):
        if b".".join(label for _, label in labels[i:]) == suffix:
            return labels[i][0]
    raise ValueError("suffix not in question name")


def encode_prefix(prefix):
    return b"".join(bytes([len(x)]) + x for x in prefix.split(b"."))


def cname_record(query, target_prefix, suffix, ttl):
    """CNAME from the QNAME to target_prefix.suffix, suffix compressed."""
    rdata = encode_prefix(target_prefix) + ptr(suffix_offset(query, suffix))
    return b"\xc0\x0c" + struct.pack("!HHIH", TYPE_CNAME, 1, ttl, len(rdata)) + rdata


def address_record(query, qtype, ttl, rdata, owner_prefix=None, suffix=None):
    """Address record owned by the QNAME or owner_prefix.suffix (compressed)."""
    owner = b"\xc0\x0c" if owner_prefix is None else (
        encode_prefix(owner_prefix) + ptr(suffix_offset(query, suffix)))
    return owner + struct.pack("!HHIH", qtype, 1, ttl, len(rdata)) + rdata


def soa_record(query, suffix, ttl, minimum):
    """SOA owned by suffix (the zone); MNAME/RNAME compressed against it."""
    off = suffix_offset(query, suffix)
    rdata = (b"\x03ns1" + ptr(off) + b"\x0ahostmaster" + ptr(off)
             + struct.pack("!IIIII", 2024010101, 7200, 3600, 1209600, minimum))
    return ptr(off) + struct.pack("!HHIH", TYPE_SOA, 1, ttl, len(rdata)) + rdata


def reply(query, answers=(), authorities=(), additionals=(), rcode=0):
    end = 12
    while query[end]:
        end += query[end] + 1
    end += 5
    return (query[:2]
            + struct.pack("!HHHHH", 0x8180 | rcode, 1, len(answers), len(authorities),
                          len(additionals))
            + query[12:end] + b"".join(answers) + b"".join(authorities)
            + b"".join(additionals))


class Zone:
    """Routes upstream queries to scripted builders; records identities."""

    def __init__(self):
        self.routes = {}
        self.queries = []

    def __call__(self, packet):
        pos, name = _name_end(packet, 12)
        qtype, _ = struct.unpack_from("!HH", packet, pos)
        self.queries.append((name, qtype))
        builder = self.routes.get((name, qtype))
        return builder(packet) if builder else None


class ReadMessage:
    """Fully decoded response under test; names resolved case-insensitively."""

    def __init__(self, msg):
        self.msg = msg
        self.txid, self.flags, _, an, ns, ar = struct.unpack_from("!HHHHHH", msg, 0)
        pos, self.qname = _name_end(msg, 12)
        self.qtype, self.qclass = struct.unpack_from("!HH", msg, pos)
        pos += 4
        self.question_wire = bytes(msg[12:pos])
        sections = []
        for count in (an, ns, ar):
            records = []
            for _ in range(count):
                pos, owner = _name_end(msg, pos)
                rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", msg, pos)
                pos += 10
                records.append({"owner": owner, "type": rtype, "class": rclass,
                                "ttl": ttl, "rdata": bytes(msg[pos:pos + rdlength]),
                                "rdata_off": pos})
                pos += rdlength
            sections.append(records)
        assert pos == len(msg), "trailing bytes in wire message"
        self.answers, self.authorities, self.additionals = sections

    @property
    def rcode(self):
        return self.flags & 0x0F

    def cname_target(self, record):
        _, target = _name_end(self.msg, record["rdata_off"])
        return target

    def soa_content(self, record):
        pos, mname = _name_end(self.msg, record["rdata_off"])
        pos, rname = _name_end(self.msg, pos)
        return mname, rname, struct.unpack_from("!IIIII", self.msg, pos)


class ReuseTestCase(CacheTestCase):
    def setUp(self):
        super().setUp()
        self.clock.value = 0.0
        self.zone = Zone()
        self.upstream = self.add_upstream(self.zone)
        self.cache = DNSCache(self.upstream.address, clock=self.clock, timeout=0.2)

    def seed_short_longalias(self):
        # short.example A -> CNAME(edge, ttl 40) + NODATA(SOA ttl 20, MINIMUM 5)
        self.zone.routes[b"short.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"edge", b"example", 40)],
            authorities=[soa_record(q, b"example", 20, 5)])
        # longalias.example AAAA -> CNAME(edge, ttl 30) + AAAA(edge, ttl 60)
        self.zone.routes[b"longalias.example", TYPE_AAAA] = lambda q: reply(
            q, answers=[cname_record(q, b"edge", b"example", 30),
                        address_record(q, TYPE_AAAA, 60, AAAA_OLD, b"edge", b"example")])


class CrossAnswerReuseTest(ReuseTestCase):
    def test_cross_answer_reuse_synthesizes_from_shared_facts(self):
        self.seed_short_longalias()
        # t=0: two upstream exchanges seed the alias relations and the
        # terminal's NODATA (A) and address set (AAAA).  Both upstream
        # packets compress names against their own question suffixes.
        r = ReadMessage(self.cache.resolve(make_query(1, b"short.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME])
        self.assertEqual(r.cname_target(r.answers[0]), b"edge.example")
        self.assertEqual(r.answers[0]["ttl"], 40)
        self.assertEqual([a["type"] for a in r.authorities], [TYPE_SOA])
        r = ReadMessage(self.cache.resolve(make_query(2, b"longalias.example", TYPE_AAAA)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME, TYPE_AAAA])
        self.assertEqual(self.zone.queries,
                         [(b"short.example", TYPE_A), (b"longalias.example", TYPE_AAAA)])

        self.clock.value = 2
        # short.example AAAA: valid alias + terminal AAAA addresses.
        r = ReadMessage(self.cache.resolve(make_query(3, b"short.example", TYPE_AAAA)))
        self.assertEqual(r.rcode, 0)
        self.assertEqual(len(r.answers), 2)
        cname, aaaa = r.answers
        self.assertEqual((cname["owner"], cname["type"], cname["ttl"]),
                         (b"short.example", TYPE_CNAME, 38))
        self.assertEqual(r.cname_target(cname), b"edge.example")
        self.assertEqual((aaaa["owner"], aaaa["type"], aaaa["ttl"]),
                         (b"edge.example", TYPE_AAAA, 58))
        self.assertEqual(aaaa["rdata"], AAAA_OLD)
        self.assertEqual(r.authorities, [])
        # longalias.example A: valid alias + terminal NODATA stays NOERROR.
        r = ReadMessage(self.cache.resolve(make_query(4, b"longalias.example", TYPE_A)))
        self.assertEqual(r.rcode, 0)
        self.assertEqual(len(r.answers), 1)
        self.assertEqual((r.answers[0]["owner"], r.answers[0]["type"], r.answers[0]["ttl"]),
                         (b"longalias.example", TYPE_CNAME, 28))
        self.assertEqual(r.cname_target(r.answers[0]), b"edge.example")
        self.assertEqual(len(r.authorities), 1)
        soa = r.authorities[0]
        self.assertEqual((soa["owner"], soa["type"], soa["ttl"]), (b"example", TYPE_SOA, 3))
        mname, rname, numbers = r.soa_content(soa)
        self.assertEqual((mname, rname), (b"ns1.example", b"hostmaster.example"))
        self.assertEqual(numbers[4], 5)
        # direct terminal queries deliver terminal results only, no CNAME.
        r = ReadMessage(self.cache.resolve(make_query(5, b"edge.example", TYPE_A)))
        self.assertEqual((r.rcode, r.answers), (0, []))
        self.assertEqual(r.authorities[0]["ttl"], 3)
        r = ReadMessage(self.cache.resolve(make_query(6, b"EDGE.EXAMPLE", TYPE_AAAA)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_AAAA])
        self.assertEqual((r.answers[0]["owner"], r.answers[0]["ttl"]), (b"edge.example", 58))
        # mixed-case and different-length questions: reassembled names
        # (including both SOA names) still decode correctly.
        r = ReadMessage(self.cache.resolve(make_query(7, b"ShOrT.ExAmPlE", TYPE_AAAA)))
        self.assertEqual(r.question_wire,
                         b"\x05ShOrT\x07ExAmPlE\x00" + struct.pack("!HH", TYPE_AAAA, 1))
        self.assertEqual(r.cname_target(r.answers[0]), b"edge.example")
        self.assertEqual(r.answers[1]["rdata"], AAAA_OLD)
        r = ReadMessage(self.cache.resolve(make_query(8, b"LONGALIAS.EXAMPLE", TYPE_A)))
        mname, rname, _ = r.soa_content(r.authorities[0])
        self.assertEqual((mname, rname), (b"ns1.example", b"hostmaster.example"))
        # synthesized flags: QR and RA set, no AA/AD; OPT echoed per caller.
        self.assertTrue(r.flags & 0x8000 and r.flags & 0x0080)
        self.assertFalse(r.flags & 0x0400 or r.flags & 0x0020)
        r = ReadMessage(self.cache.resolve(make_query(9, b"edge.example", TYPE_AAAA,
                                                      udp_size=512)))
        self.assertEqual(r.additionals[0]["type"], 41)
        # the whole cross-query group used no further upstream exchanges
        self.assertEqual(len(self.zone.queries), 2)
        self.assertEqual((self.cache.hits, self.cache.misses), (7, 2))

    def test_nxdomain_removes_terminal_then_expires(self):
        self.seed_short_longalias()
        self.cache.resolve(make_query(1, b"short.example", TYPE_A))
        self.cache.resolve(make_query(2, b"longalias.example", TYPE_AAAA))
        # t=5: the A NODATA (lifetime min(20,5)=5) has just expired; the
        # upstream removes the terminal name outright (SOA ttl 20, MINIMUM 8).
        self.clock.value = 5
        nxdomain = lambda q: reply(q, authorities=[soa_record(q, b"example", 20, 8)],
                                   rcode=3)
        self.zone.routes[b"edge.example", TYPE_A] = nxdomain
        self.zone.routes[b"edge.example", TYPE_AAAA] = nxdomain
        r = ReadMessage(self.cache.resolve(make_query(3, b"edge.example", TYPE_A)))
        self.assertEqual(r.rcode, 3)
        self.assertEqual(r.authorities[0]["ttl"], 8)  # min(20, 8) on delivery
        self.assertEqual(self.zone.queries[-1], (b"edge.example", TYPE_A))
        upstream_so_far = len(self.zone.queries)

        # t=6: direct entry and both aliases serve the NXDOMAIN locally;
        # the old AAAA addresses (original TTL kept upstream-side) are gone.
        self.clock.value = 6
        for txid, name in ((4, b"edge.example"), (5, b"short.example"),
                           (6, b"longalias.example")):
            r = ReadMessage(self.cache.resolve(make_query(txid, name, TYPE_AAAA)))
            self.assertEqual(r.rcode, 3, name)
            self.assertEqual((r.authorities[0]["type"], r.authorities[0]["ttl"]),
                             (TYPE_SOA, 7))
            if name == b"edge.example":
                self.assertEqual(r.answers, [])
            else:  # each alias still carries its own CNAME
                self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME])
                self.assertEqual(r.cname_target(r.answers[0]), b"edge.example")
        r = ReadMessage(self.cache.resolve(make_query(7, b"short.example", TYPE_AAAA)))
        self.assertEqual(r.answers[0]["ttl"], 34)
        r = ReadMessage(self.cache.resolve(make_query(8, b"longalias.example", TYPE_AAAA)))
        self.assertEqual(r.answers[0]["ttl"], 24)
        self.assertEqual(len(self.zone.queries), upstream_so_far)
        # a caller with a different RD bit cannot spend this negative evidence
        r = ReadMessage(self.cache.resolve(make_query(9, b"edge.example", TYPE_AAAA,
                                                      rd=False)))
        self.assertEqual(r.rcode, 3)
        self.assertEqual(self.zone.queries[-1], (b"edge.example", TYPE_AAAA))
        self.assertEqual(len(self.zone.queries), upstream_so_far + 1)

        # t=13: the NXDOMAIN (lifetime 8 from t=5) has just expired; the
        # name is back upstream with new AAAA addresses at the original TTL.
        self.clock.value = 13
        self.zone.routes[b"edge.example", TYPE_AAAA] = lambda q: reply(
            q, answers=[address_record(q, TYPE_AAAA, 60, AAAA_NEW)])
        r = ReadMessage(self.cache.resolve(make_query(10, b"edge.example", TYPE_AAAA)))
        self.assertEqual(r.rcode, 0)
        self.assertEqual([a["rdata"] for a in r.answers], [AAAA_NEW])
        self.assertEqual(r.answers[0]["ttl"], 60)
        self.assertEqual(self.zone.queries[-1], (b"edge.example", TYPE_AAAA))
        upstream_so_far = len(self.zone.queries)
        # still-valid aliases reuse the recovered addresses immediately --
        # the new address (not a stale hit) proves the recovery.
        r = ReadMessage(self.cache.resolve(make_query(11, b"short.example", TYPE_AAAA)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME, TYPE_AAAA])
        self.assertEqual(r.answers[0]["ttl"], 27)
        self.assertEqual((r.answers[1]["rdata"], r.answers[1]["ttl"]), (AAAA_NEW, 60))
        r = ReadMessage(self.cache.resolve(make_query(12, b"longalias.example", TYPE_AAAA)))
        self.assertEqual(r.answers[1]["rdata"], AAAA_NEW)
        self.assertEqual(len(self.zone.queries), upstream_so_far)

    def test_positive_from_new_alias_supersedes_nxdomain(self):
        # the terminal is NXDOMAIN via one alias...
        self.zone.routes[b"aliasone.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"gone", b"example", 30)],
            authorities=[soa_record(q, b"example", 20, 8)], rcode=3)
        r = ReadMessage(self.cache.resolve(make_query(1, b"aliasone.example", TYPE_A)))
        self.assertEqual(r.rcode, 3)
        r = ReadMessage(self.cache.resolve(make_query(2, b"gone.example", TYPE_A)))
        self.assertEqual(r.rcode, 3)  # served locally
        self.assertEqual(len(self.zone.queries), 1)
        # ...until a previously unseen alias brings a positive answer
        self.clock.value = 1
        self.zone.routes[b"newalias.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"gone", b"example", 25),
                        address_record(q, TYPE_A, 50, ADDR_V4, b"gone", b"example")])
        r = ReadMessage(self.cache.resolve(make_query(3, b"newalias.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME, TYPE_A])
        # the old NXDOMAIN is superseded: direct entry and the older alias
        # both see the new terminal state without further upstream traffic
        r = ReadMessage(self.cache.resolve(make_query(4, b"gone.example", TYPE_A)))
        self.assertEqual((r.rcode, [a["type"] for a in r.answers]), (0, [TYPE_A]))
        self.assertEqual(r.answers[0]["rdata"], ADDR_V4)
        r = ReadMessage(self.cache.resolve(make_query(5, b"aliasone.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME, TYPE_A])
        self.assertEqual(r.answers[1]["rdata"], ADDR_V4)
        self.assertEqual(self.zone.queries,
                         [(b"aliasone.example", TYPE_A), (b"newalias.example", TYPE_A)])

    def test_unqualified_negative_and_upstream_failure_keep_state(self):
        # seed an alias relation and terminal addresses
        self.zone.routes[b"aliasf.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"stable", b"example", 30),
                        address_record(q, TYPE_A, 60, ADDR_V4, b"stable", b"example")])
        self.cache.resolve(make_query(1, b"aliasf.example", TYPE_A))
        # NXDOMAIN without an SOA: delivered, but forms no reusable
        # negative and invalidates nothing
        self.zone.routes[b"stable.example", TYPE_AAAA] = lambda q: reply(q, rcode=3)
        for txid in (2, 3):
            r = ReadMessage(self.cache.resolve(make_query(txid, b"stable.example",
                                                          TYPE_AAAA)))
            self.assertEqual(r.rcode, 3)
        self.assertEqual(self.zone.queries, [(b"aliasf.example", TYPE_A)]
                         + [(b"stable.example", TYPE_AAAA)] * 2)
        # the valid alias relation and addresses are unpolluted
        r = ReadMessage(self.cache.resolve(make_query(4, b"aliasf.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME, TYPE_A])
        self.assertEqual(len(self.zone.queries), 3)
        # upstream failure propagates to the caller, with no side effects
        self.zone.routes[b"aliasf.example", TYPE_AAAA] = None  # silence
        with self.assertRaises(socket.timeout):
            self.cache.resolve(make_query(5, b"aliasf.example", TYPE_AAAA))
        r = ReadMessage(self.cache.resolve(make_query(6, b"aliasf.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME, TYPE_A])
        self.assertEqual(len(self.zone.queries), 4)

    def test_capacity_eviction_breaks_synthesis(self):
        cache = DNSCache(self.upstream.address, clock=self.clock, capacity=1, timeout=0.2)
        self.zone.routes[b"aliasb.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"edge", b"example", 40),
                        address_record(q, TYPE_A, 60, ADDR_V4, b"edge", b"example")])
        # the exchange's answer is delivered in full even though
        # capacity 1 cannot retain both of its facts
        r = ReadMessage(cache.resolve(make_query(1, b"aliasb.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME, TYPE_A])
        # deterministic eviction (earliest expiry first) dropped the
        # alias relation (40 < 60); the terminal address set remains
        r = ReadMessage(cache.resolve(make_query(2, b"edge.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_A])
        self.assertEqual(len(self.zone.queries), 1)
        # the alias query can no longer be synthesized and goes upstream
        cache.resolve(make_query(3, b"aliasb.example", TYPE_A))
        self.assertEqual(self.zone.queries, [(b"aliasb.example", TYPE_A)] * 2)


class FactLifecycleTest(ReuseTestCase):
    def test_zero_ttl_facts_apply_only_to_their_exchange(self):
        # a zero-TTL CNAME is delivered but not retained; the positive
        # terminal evidence it carried is stored on its own merits
        self.zone.routes[b"zeroalias.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"edge", b"example", 0),
                        address_record(q, TYPE_A, 60, ADDR_V4, b"edge", b"example")])
        r = ReadMessage(self.cache.resolve(make_query(1, b"zeroalias.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME, TYPE_A])
        self.assertEqual(r.answers[0]["ttl"], 0)
        r = ReadMessage(self.cache.resolve(make_query(2, b"edge.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_A])  # terminal fact kept
        self.cache.resolve(make_query(3, b"zeroalias.example", TYPE_A))
        self.assertEqual(self.zone.queries, [(b"zeroalias.example", TYPE_A)] * 2)

        # a zero-TTL NXDOMAIN still invalidates conflicting addresses
        self.zone.routes[b"victim.example", TYPE_A] = lambda q: reply(
            q, answers=[address_record(q, TYPE_A, 60, ADDR_V4)])
        self.cache.resolve(make_query(4, b"victim.example", TYPE_A))
        self.zone.routes[b"valias.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"victim", b"example", 30)],
            authorities=[soa_record(q, b"example", 0, 5)], rcode=3)
        r = ReadMessage(self.cache.resolve(make_query(5, b"valias.example", TYPE_A)))
        self.assertEqual(r.rcode, 3)
        # old addresses are gone and the zero-TTL negative was not
        # retained: the terminal query goes upstream and finds the
        # name's new addresses
        self.zone.routes[b"victim.example", TYPE_A] = lambda q: reply(
            q, answers=[address_record(q, TYPE_A, 60, ADDR_V4_NEW)])
        r = ReadMessage(self.cache.resolve(make_query(6, b"victim.example", TYPE_A)))
        self.assertEqual([a["rdata"] for a in r.answers], [ADDR_V4_NEW])
        self.assertEqual(self.zone.queries[-1], (b"victim.example", TYPE_A))
        # the still-valid alias relation immediately serves the new addresses
        r = ReadMessage(self.cache.resolve(make_query(7, b"valias.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME, TYPE_A])
        self.assertEqual(r.answers[1]["rdata"], ADDR_V4_NEW)

    def test_nodata_replaces_only_its_own_type(self):
        self.zone.routes[b"dual.example", TYPE_A] = lambda q: reply(
            q, answers=[address_record(q, TYPE_A, 100, ADDR_V4)])
        self.zone.routes[b"dual.example", TYPE_AAAA] = lambda q: reply(
            q, answers=[address_record(q, TYPE_AAAA, 100, AAAA_OLD)])
        self.cache.resolve(make_query(1, b"dual.example", TYPE_A))
        self.cache.resolve(make_query(2, b"dual.example", TYPE_AAAA))
        # an alias answer brings NODATA for the terminal's A type only
        self.zone.routes[b"dualalias.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"dual", b"example", 30)],
            authorities=[soa_record(q, b"example", 20, 5)])
        self.cache.resolve(make_query(3, b"dualalias.example", TYPE_A))
        r = ReadMessage(self.cache.resolve(make_query(4, b"dual.example", TYPE_A)))
        self.assertEqual((r.rcode, r.answers), (0, []))
        self.assertEqual([a["type"] for a in r.authorities], [TYPE_SOA])
        r = ReadMessage(self.cache.resolve(make_query(5, b"dual.example", TYPE_AAAA)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_AAAA])  # untouched
        r = ReadMessage(self.cache.resolve(make_query(6, b"dualalias.example", TYPE_AAAA)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME, TYPE_AAAA])
        self.assertEqual(len(self.zone.queries), 3)

    def test_alias_retarget_recognises_only_the_new_target(self):
        self.zone.routes[b"aliased.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"one", b"example", 10),
                        address_record(q, TYPE_A, 60, ADDR_V4, b"one", b"example")])
        self.cache.resolve(make_query(1, b"aliased.example", TYPE_A))
        self.clock.value = 11  # first CNAME (ttl 10) has expired
        self.zone.routes[b"aliased.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"two", b"example", 10),
                        address_record(q, TYPE_A, 60, ADDR_V4_NEW, b"two", b"example")])
        self.cache.resolve(make_query(2, b"aliased.example", TYPE_A))
        r = ReadMessage(self.cache.resolve(make_query(3, b"aliased.example", TYPE_A)))
        self.assertEqual(r.cname_target(r.answers[0]), b"two.example")
        self.assertEqual(r.answers[1]["rdata"], ADDR_V4_NEW)
        self.assertEqual(len(self.zone.queries), 2)

    def test_terminal_that_became_alias_leaves_its_old_role(self):
        self.zone.routes[b"shape.example", TYPE_A] = lambda q: reply(
            q, answers=[address_record(q, TYPE_A, 100, ADDR_V4)])
        self.cache.resolve(make_query(1, b"shape.example", TYPE_A))
        # the name turns into an alias while its terminal addresses
        # (ttl 100) are still valid: the alias answer for the other
        # query type makes it leave the terminal role for both types
        self.clock.value = 11
        self.zone.routes[b"shape.example", TYPE_AAAA] = lambda q: reply(
            q, answers=[cname_record(q, b"other", b"example", 30),
                        address_record(q, TYPE_AAAA, 60, AAAA_OLD, b"other", b"example")])
        self.cache.resolve(make_query(2, b"shape.example", TYPE_AAAA))
        r = ReadMessage(self.cache.resolve(make_query(3, b"shape.example", TYPE_AAAA)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_CNAME, TYPE_AAAA])
        # the alias relation expires at t=41; the stale terminal
        # addresses (ttl 100) must not resurface afterwards
        self.clock.value = 42
        self.zone.routes[b"shape.example", TYPE_A] = lambda q: reply(
            q, answers=[address_record(q, TYPE_A, 60, ADDR_V4_NEW)])
        r = ReadMessage(self.cache.resolve(make_query(4, b"shape.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_A])
        self.assertEqual(r.answers[0]["rdata"], ADDR_V4_NEW)
        self.assertEqual(self.zone.queries, [(b"shape.example", TYPE_A),
                                             (b"shape.example", TYPE_AAAA),
                                             (b"shape.example", TYPE_A)])

    def test_alias_that_became_terminal_leaves_its_old_role(self):
        self.zone.routes[b"shape2.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"other2", b"example", 100),
                        address_record(q, TYPE_A, 10, ADDR_V4, b"other2", b"example")])
        self.cache.resolve(make_query(1, b"shape2.example", TYPE_A))
        self.clock.value = 11  # target addresses expired; alias still valid
        # upstream now answers for the name directly (no CNAME): the
        # name is a terminal again and the alias relation must be dropped
        self.zone.routes[b"shape2.example", TYPE_A] = lambda q: reply(
            q, answers=[address_record(q, TYPE_A, 60, ADDR_V4_NEW)])
        r = ReadMessage(self.cache.resolve(make_query(2, b"shape2.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_A])
        r = ReadMessage(self.cache.resolve(make_query(3, b"shape2.example", TYPE_A)))
        self.assertEqual([a["type"] for a in r.answers], [TYPE_A])  # direct, no CNAME
        self.assertEqual(r.answers[0]["rdata"], ADDR_V4_NEW)
        self.assertEqual(len(self.zone.queries), 2)

    def test_nxdomain_invalidates_whole_response_entries(self):
        # a response outside the reusable shapes (extra non-OPT
        # additional record) is cached whole
        self.zone.routes[b"legacy.example", TYPE_A] = lambda q: reply(
            q, answers=[address_record(q, TYPE_A, 60, ADDR_V4)],
            additionals=[address_record(q, TYPE_A, 60, b"\x0a\x00\x00\x63")])
        self.cache.resolve(make_query(1, b"legacy.example", TYPE_A))
        self.cache.resolve(make_query(2, b"legacy.example", TYPE_A))
        self.assertEqual(len(self.zone.queries), 1)  # whole-response hit
        # an alias answer now reports the terminal name removed
        self.zone.routes[b"aliasl.example", TYPE_A] = lambda q: reply(
            q, answers=[cname_record(q, b"legacy", b"example", 30)],
            authorities=[soa_record(q, b"example", 20, 8)], rcode=3)
        self.cache.resolve(make_query(3, b"aliasl.example", TYPE_A))
        # the old whole-response answer is invalidated as well
        r = ReadMessage(self.cache.resolve(make_query(4, b"legacy.example", TYPE_A)))
        self.assertEqual(r.rcode, 3)
        self.assertEqual(len(self.zone.queries), 2)
        # and the alias entry delivers the NXDOMAIN with its own CNAME
        r = ReadMessage(self.cache.resolve(make_query(5, b"aliasl.example", TYPE_A)))
        self.assertEqual((r.rcode, [a["type"] for a in r.answers]), (3, [TYPE_CNAME]))
        self.assertEqual(len(self.zone.queries), 2)


if __name__ == "__main__":
    unittest.main()
