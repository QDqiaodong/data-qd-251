"""A bounded UDP DNS forwarding cache with TTL-aged wire responses.

Callers may attach a single EDNS0 OPT record declaring their maximum UDP
response size (declared range 512-4096; lower values are treated as the
512 protocol floor, higher values are rejected).  The cache always asks
the upstream for the fullest answer (OPT CLASS 4096), retries the same
request over TCP when the upstream UDP response is truncated, caches
only complete validated responses, and truncates per caller at
resource-record boundaries.  Cache entries are shared by callers with
different UDP sizes: the key is the normalised question plus the RD bit.

Validated IN A/AAAA responses in one of the reusable shapes are
decomposed into independent facts instead of whole responses -- a
one-hop CNAME alias relation, a terminal address set, or an SOA-backed
negative result (NODATA for the queried type, NXDOMAIN for the whole
name) -- so that later queries for the same terminal, reached directly
or through any known alias, are answered locally while the underlying
facts remain valid.  Anything else keeps the whole-response behaviour.
"""
import socket
import struct
import threading
import time
from collections import OrderedDict, namedtuple

_TYPE_A = 1
_TYPE_CNAME = 5
_TYPE_SOA = 6
_TYPE_AAAA = 28
_TYPE_OPT = 41
_CLASS_IN = 1
_RCODE_NOERROR = 0
_RCODE_NXDOMAIN = 3
_OPT_VERSION_MASK = 0x00FF0000
_MIN_UDP_PAYLOAD = 512
_MAX_UDP_PAYLOAD = 4096
_UPSTREAM_UDP_PAYLOAD = 4096
_OPT_WIRE_LEN = 11  # root owner label + TYPE + CLASS + TTL + RDLENGTH
_TC_BIT = 0x02
_MAX_ANSWER_RECORDS = 16

_UPSTREAM = object()  # _lookup_facts sentinel: caller's question goes upstream


def _name_end(packet, offset):
    seen = set()
    jumped = False
    labels = []
    while True:
        if offset >= len(packet):
            raise ValueError("truncated DNS name")
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if pointer >= len(packet) or pointer in seen:
                raise ValueError("invalid DNS compression pointer")
            seen.add(pointer)
            if not jumped:
                end = offset + 2
                jumped = True
            offset = pointer
            continue
        if length & 0xC0 or length > 63:
            raise ValueError("invalid DNS label")
        offset += 1
        if length == 0:
            return (end if jumped else offset), b".".join(labels).lower()
        if offset + length > len(packet):
            raise ValueError("truncated DNS label")
        labels.append(packet[offset:offset + length])
        offset += length
        if sum(map(len, labels)) + len(labels) > 255:
            raise ValueError("DNS name too long")


def _encode_name(name):
    """Uncompressed wire encoding of a lowered dot-joined name."""
    if not name:
        return b"\0"
    return b"".join(bytes([len(label)]) + label for label in name.split(b".")) + b"\0"


def _zone_covers(owner, name):
    """True when owner is name itself or one of its ancestors, label-wise."""
    return not owner or name == owner or name.endswith(b"." + owner)


def _questions_end(packet):
    if len(packet) < 12:
        raise ValueError("truncated DNS header")
    qd = struct.unpack_from("!H", packet, 4)[0]
    if qd != 1:
        raise ValueError("exactly one question is supported")
    end, name = _name_end(packet, 12)
    if end + 4 > len(packet):
        raise ValueError("truncated DNS question")
    qtype, qclass = struct.unpack_from("!HH", packet, end)
    return end + 4, name, qtype, qclass


def _rr_spans(packet, offset, count):
    """Parse count resource records at offset; return (spans, end).

    Each span is (start, end, ttl_offset, rtype, ttl).
    """
    spans = []
    pos = offset
    for _ in range(count):
        start = pos
        pos, _ = _name_end(packet, pos)
        if pos + 10 > len(packet):
            raise ValueError("truncated resource record")
        rtype, _, ttl, rdlength = struct.unpack_from("!HHIH", packet, pos)
        ttl_pos = pos + 4
        pos += 10
        if pos + rdlength > len(packet):
            raise ValueError("truncated resource data")
        spans.append((start, pos + rdlength, ttl_pos, rtype, ttl))
        pos += rdlength
    return spans, pos


def _validate_query(packet):
    """Validate a caller query and return its parsed shape.

    Returns (question_end, name, qtype, qclass, udp_size) where udp_size is
    None for plain queries and the caller's effective UDP payload size
    (512-4096) for queries carrying one valid OPT record.
    """
    q_end, name, qtype, qclass = _questions_end(packet)
    _, _, an, ns, ar = struct.unpack_from("!HHHHH", packet, 2)
    if an or ns:
        raise ValueError("query resource records are not supported")
    if not ar:
        return q_end, name, qtype, qclass, None
    if ar != 1:
        raise ValueError("only a single OPT additional record is supported")
    pos, owner = _name_end(packet, q_end)
    if owner:
        raise ValueError("OPT record owner must be the root name")
    if pos + 10 > len(packet):
        raise ValueError("truncated OPT record")
    rtype, udp_size, ttl, rdlength = struct.unpack_from("!HHIH", packet, pos)
    if rtype != _TYPE_OPT:
        raise ValueError("additional record must be an EDNS OPT record")
    if pos + 10 + rdlength != len(packet):
        raise ValueError("OPT options length does not match the packet")
    if rdlength:
        raise ValueError("EDNS options are not supported")
    if ttl & _OPT_VERSION_MASK:
        raise ValueError("unsupported EDNS version")
    if udp_size > _MAX_UDP_PAYLOAD:
        raise ValueError("EDNS UDP payload size out of range")
    return q_end, name, qtype, qclass, max(_MIN_UDP_PAYLOAD, udp_size)


def _parse_response(packet):
    """Fully parse a response; raise ValueError on any structural error."""
    q_end, name, qtype, qclass = _questions_end(packet)
    an, ns, ar = struct.unpack_from("!HHH", packet, 6)
    an_spans, pos = _rr_spans(packet, q_end, an)
    ns_spans, pos = _rr_spans(packet, pos, ns)
    ar_spans, pos = _rr_spans(packet, pos, ar)
    if pos != len(packet):
        raise ValueError("trailing DNS response bytes")
    return q_end, name, qtype, qclass, an_spans, ns_spans, ar_spans


_RR = namedtuple("_RR", ("owner", "rtype", "rclass", "ttl", "rdata_start", "rdata_end"))


def _read_rr(packet, offset):
    """Parse one resource record fully; return (end, _RR)."""
    pos, owner = _name_end(packet, offset)
    if pos + 10 > len(packet):
        raise ValueError("truncated resource record")
    rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", packet, pos)
    pos += 10
    if pos + rdlength > len(packet):
        raise ValueError("truncated resource data")
    return pos + rdlength, _RR(owner, rtype, rclass, ttl, pos, pos + rdlength)


# alias: (target, cname_ttl) or None; payload: address records for "addr"
# ((ttl, rdata), ...), SOA content for negatives ((owner, mname, rname,
# serial, refresh, retry, expire, minimum)).
_Facts = namedtuple("_Facts", ("alias", "terminal", "kind", "ra", "payload", "lifetime"))


def _extract_facts(msg, name, qtype, qclass):
    """Decompose a validated upstream response into reusable facts.

    Only IN A/AAAA responses in a reusable shape qualify: a NOERROR
    answer with 1-16 same-owner address records of the queried type
    (held by the question name directly or by the target of a single
    CNAME hop from it, with no authority records and at most one OPT
    additional), or a negative answer (NODATA or NXDOMAIN) whose answer
    section holds nothing beyond that optional CNAME hop and whose
    authority section is exactly one IN SOA owned by the terminal's
    zone.  Anything else -- SERVFAIL, multi-hop aliases, extra records,
    unqualified negatives -- yields None and keeps the whole-response
    behaviour; no partial facts are ever produced.
    """
    if qclass != _CLASS_IN or qtype not in (_TYPE_A, _TYPE_AAAA):
        return None
    try:
        pos = _questions_end(msg)[0]
        sections = []
        for count in struct.unpack_from("!HHH", msg, 6):
            records = []
            for _ in range(count):
                pos, record = _read_rr(msg, pos)
                records.append(record)
            sections.append(records)
        if pos != len(msg):
            return None
        answers, authorities, additionals = sections
        if len(additionals) > 1 or any(r.rtype != _TYPE_OPT for r in additionals):
            return None
        alias = None
        rest = answers
        if (answers and answers[0].rtype == _TYPE_CNAME
                and answers[0].rclass == _CLASS_IN and answers[0].owner == name):
            end, target = _name_end(msg, answers[0].rdata_start)
            if end != answers[0].rdata_end:
                return None
            alias = (target, answers[0].ttl)
            rest = answers[1:]
        terminal = alias[0] if alias else name
        rcode = msg[3] & 0x0F
        ra = bool(msg[3] & 0x80)
        if rcode == _RCODE_NOERROR and rest:
            if authorities or not 1 <= len(rest) <= _MAX_ANSWER_RECORDS:
                return None
            size = 4 if qtype == _TYPE_A else 16
            records = []
            for record in rest:
                if (record.owner, record.rtype, record.rclass) != (terminal, qtype, _CLASS_IN):
                    return None
                if record.rdata_end - record.rdata_start != size:
                    return None
                records.append((record.ttl, bytes(msg[record.rdata_start:record.rdata_end])))
            lifetime = min(ttl for ttl, _ in records)
            return _Facts(alias, terminal, "addr", ra, tuple(records), lifetime)
        if rcode in (_RCODE_NOERROR, _RCODE_NXDOMAIN) and not rest:
            if len(authorities) != 1:
                return None
            (soa,) = authorities
            if (soa.rtype, soa.rclass) != (_TYPE_SOA, _CLASS_IN):
                return None
            if not _zone_covers(soa.owner, terminal):
                return None
            pos, mname = _name_end(msg, soa.rdata_start)
            pos, rname = _name_end(msg, pos)
            if pos + 20 != soa.rdata_end:
                return None
            numbers = struct.unpack_from("!IIIII", msg, pos)
            lifetime = min(soa.ttl, numbers[4])  # min(SOA TTL, MINIMUM)
            kind = "nodata" if rcode == _RCODE_NOERROR else "nx"
            return _Facts(alias, terminal, kind, ra,
                          (soa.owner, mname, rname) + numbers, lifetime)
    except ValueError:
        pass
    return None


def _age_response(packet, age):
    """Decrease every resource record TTL by age seconds; return min TTL."""
    q_end, _, _, _ = _questions_end(packet)
    an, ns, ar = struct.unpack_from("!HHH", packet, 6)
    ttls = []
    pos = q_end
    for count in (an, ns, ar):
        spans, pos = _rr_spans(packet, pos, count)
        for _, _, ttl_pos, _, ttl in spans:
            struct.pack_into("!I", packet, ttl_pos, max(0, ttl - age))
            ttls.append(ttl)
    if pos != len(packet):
        raise ValueError("trailing DNS response bytes")
    return min(ttls) if ttls else 0


def _check_response_match(query, name, qtype, qclass, response):
    _, rname, rtype, rclass = _questions_end(response)
    if (response[:2] != query[:2] or not response[2] & 0x80
            or response[2] & 0x78 != query[2] & 0x78
            or (rname, rtype, rclass) != (name, qtype, qclass)):
        raise ValueError("upstream returned mismatched or non-response DNS packet")


def _upstream_query(query, q_end):
    """The caller's query carrying a single max-size OPT record upstream."""
    msg = bytearray(query[:q_end])
    msg += b"\x00" + struct.pack("!HHIH", _TYPE_OPT, _UPSTREAM_UDP_PAYLOAD, 0, 0)
    struct.pack_into("!H", msg, 10, 1)
    return bytes(msg)


def _recv_exactly(sock, length):
    chunks = []
    while length:
        chunk = sock.recv(length)
        if not chunk:
            raise ValueError("truncated DNS TCP frame from upstream")
        chunks.append(chunk)
        length -= len(chunk)
    return b"".join(chunks)


def _truncate_message(msg, cap, q_end, has_opt):
    """Shorten a wire response to at most cap bytes at RR boundaries.

    Keeps the header, question and OPT record, then as many whole Answer,
    Authority and Additional records as fit, in order; updates the section
    counts and sets TC.
    """
    opt = bytes(msg[-_OPT_WIRE_LEN:]) if has_opt else b""
    budget = cap - len(opt)
    an, ns, ar = struct.unpack_from("!HHH", msg, 6)
    if has_opt:
        ar -= 1
    counts = []
    pos = end = q_end
    stop = False
    for count in (an, ns, ar):
        kept = 0
        while not stop and kept < count:
            rr_end, _ = _name_end(msg, pos)
            if rr_end + 10 > len(msg):
                raise ValueError("truncated resource record")
            rdlength = struct.unpack_from("!H", msg, rr_end + 8)[0]
            rr_end += 10 + rdlength
            if rr_end > len(msg):
                raise ValueError("truncated resource data")
            if rr_end > budget:
                stop = True
            else:
                kept += 1
                pos = end = rr_end
        counts.append(kept)
    result = bytearray(msg[:end])
    if has_opt:
        result += opt
        counts[2] += 1
    struct.pack_into("!HHH", result, 6, *counts)
    result[2] |= _TC_BIT
    return result


_Entry = namedtuple("_Entry", ("expiry", "size", "stored_at", "kind", "data"))


def _soa_wire_size(soa):
    """Retained size of a negative fact: the re-synthesized SOA record."""
    owner, mname, rname = soa[0], soa[1], soa[2]
    return len(_encode_name(owner)) + 10 + len(_encode_name(mname)) + len(_encode_name(rname)) + 20


class DNSCache:
    """Forwarding DNS cache for one IPv4 upstream and single-question queries.

    All entries share one OrderedDict, one entry-count budget
    (``capacity``, default 16) and one byte budget (MAX_TOTAL_BYTES,
    64 KiB of retained DNS data):

    * whole validated upstream responses, keyed by the normalised
      question plus the RD bit and counted by stored wire length, and
    * reusable facts decomposed from validated IN A/AAAA responses,
      scoped by QCLASS and RD bit: a one-hop alias relation (CNAME
      target, aged by the CNAME TTL, shared by both address types), a
      terminal address set (aged by the group's minimum TTL), or a
      negative result (NODATA for one type, NXDOMAIN for both, aged by
      min(SOA TTL, SOA MINIMUM)).  Fact sizes are counted as the wire
      length of the records they re-synthesize, names uncompressed.

    An entry is invalid the moment the clock reaches its deadline.
    New entries are always admitted unless they alone exceed the byte
    budget; room is made by evicting the earliest-expiring entries
    (ties broken by insertion order).  Zero-TTL facts apply only to the
    exchange that carried them -- including invalidation of conflicting
    older data -- and are not retained.
    """

    MAX_TOTAL_BYTES = 64 * 1024

    def __init__(self, upstream, *, capacity=16, clock=time.monotonic, timeout=2.0):
        if capacity < 1:
            raise ValueError("capacity must be positive")
        self.upstream, self.capacity, self.clock, self.timeout = upstream, capacity, clock, timeout
        self._entries = OrderedDict()
        self._bytes = 0
        self._lock = threading.Lock()
        self.hits = self.misses = 0

    def resolve(self, query):
        q_end, name, qtype, qclass, udp_size = _validate_query(query)
        if query[2] & 0x80 or query[2] & 0x78:
            raise ValueError("only standard DNS queries are supported")
        has_edns = udp_size is not None
        cap = udp_size if has_edns else _MIN_UDP_PAYLOAD
        rd = query[2] & 0x01
        reusable = qclass == _CLASS_IN and qtype in (_TYPE_A, _TYPE_AAAA)
        now = self.clock()
        with self._lock:
            plan = self._lookup_facts(name, qtype, qclass, rd, now) if reusable else None
            if plan is not None and plan is not _UPSTREAM:
                self.hits += 1
                return self._synthesize(plan, query, q_end, has_edns, cap, now)
            if plan is None:
                key = ("msg", name, qtype, qclass, rd)
                entry = self._valid_entry(key, now)
                if entry is not None:
                    self._entries.move_to_end(key)
                    self.hits += 1
                    return self._deliver(entry.data, entry.stored_at, query, q_end, has_edns, cap, now)
            self.misses += 1
        stored, stored_at, lifetime, facts = self._fetch(query, q_end, name, qtype, qclass)
        if facts is not None:
            with self._lock:
                self._apply_facts(facts, name, qtype, qclass, rd, stored_at)
        elif lifetime:
            self._store(("msg", name, qtype, qclass, rd), stored, stored_at, lifetime)
        return self._deliver(stored, stored_at, query, q_end, has_edns, cap, self.clock())

    def _fetch(self, query, q_end, name, qtype, qclass):
        upstream_query = _upstream_query(query, q_end)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(upstream_query, self.upstream)
            response, _ = sock.recvfrom(65535)
        _check_response_match(query, name, qtype, qclass, response)
        if response[2] & _TC_BIT:
            # Never forward or cache a truncated UDP packet: retry over TCP.
            response = self._tcp_exchange(upstream_query)
            _check_response_match(query, name, qtype, qclass, response)
            if response[2] & _TC_BIT:
                raise ValueError("upstream TCP response is still truncated")
        rq_end, _, _, _, an_spans, ns_spans, ar_spans = _parse_response(response)
        facts = _extract_facts(response, name, qtype, qclass)
        kept_ar = [span for span in ar_spans if span[3] != _TYPE_OPT]
        spans = an_spans + ns_spans + kept_ar
        stored = bytearray(response[:rq_end])
        for start, end, _, _, _ in spans:
            stored += response[start:end]
        struct.pack_into("!H", stored, 10, len(kept_ar))
        if facts is not None and facts.kind != "addr":
            # A negative result's external SOA TTL is min(SOA TTL,
            # MINIMUM): clamp the delivered copy too, not just the fact.
            _, _, _, _, _, stored_ns, _ = _parse_response(stored)
            for _, _, ttl_pos, rtype, _ in stored_ns:
                if rtype == _TYPE_SOA:
                    struct.pack_into("!I", stored, ttl_pos, facts.lifetime)
        ttls = [span[4] for span in spans]
        lifetime = min(ttls) if ttls and not response[3] & 0x0F else 0
        return bytes(stored), self.clock(), lifetime, facts

    def _tcp_exchange(self, request):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(self.upstream)
            sock.sendall(struct.pack("!H", len(request)) + request)
            (length,) = struct.unpack("!H", _recv_exactly(sock, 2))
            if not length:
                raise ValueError("upstream sent a zero-length DNS TCP frame")
            return _recv_exactly(sock, length)

    def _store(self, key, stored, stored_at, lifetime):
        with self._lock:
            self._insert(key, stored_at + lifetime, len(stored), stored_at, "msg", stored)

    def _insert(self, key, expiry, size, stored_at, kind, data):
        # Caller must hold the lock.  New entries are always admitted
        # unless they alone exceed the byte budget; room is made by
        # evicting the earliest-expiring entries (ties: oldest first).
        if size > self.MAX_TOTAL_BYTES:
            return
        self._delete(key)
        while self._entries and (
                len(self._entries) >= self.capacity
                or self._bytes + size > self.MAX_TOTAL_BYTES):
            oldest = min(self._entries, key=lambda k: self._entries[k].expiry)
            self._delete(oldest)
        self._entries[key] = _Entry(expiry, size, stored_at, kind, data)
        self._bytes += size

    def _delete(self, key):
        entry = self._entries.pop(key, None)
        if entry is not None:
            self._bytes -= entry.size

    def _valid_entry(self, key, now):
        entry = self._entries.get(key)
        if entry is None:
            return None
        if entry.expiry > now:
            return entry
        self._delete(key)
        return None

    def _lookup_facts(self, name, qtype, qclass, rd, now):
        """Resolve reusable facts into a synthesis plan.

        Returns (alias_entry, fact_key, fact_entry) for a local answer,
        None when no facts cover the question (a whole-response entry
        may still apply), or _UPSTREAM when a valid alias exists but the
        terminal evidence is missing -- the caller's original question
        then goes upstream as-is; no terminal-only lookup is performed.
        """
        alias_key = ("alias", name, qclass, rd)
        alias_entry = self._valid_entry(alias_key, now)
        if alias_entry is not None:
            found = self._terminal_fact(alias_entry.data[0], qtype, qclass, rd, now)
            if found is None:
                return _UPSTREAM
            self._entries.move_to_end(alias_key)
            return alias_entry, found[0], found[1]
        found = self._terminal_fact(name, qtype, qclass, rd, now)
        if found is None:
            return None
        return None, found[0], found[1]

    def _terminal_fact(self, terminal, qtype, qclass, rd, now):
        for key in (("nx", terminal, qclass, rd),
                    ("nodata", terminal, qtype, qclass, rd),
                    ("addr", terminal, qtype, qclass, rd)):
            entry = self._valid_entry(key, now)
            if entry is not None:
                self._entries.move_to_end(key)
                return key, entry
        return None

    def _apply_facts(self, facts, name, qtype, qclass, rd, stored_at):
        """Atomically replace conflicting cached data with new evidence.

        The lock must be held.  Invalidations happen even for zero-TTL
        evidence; only positive-lifetime facts are retained.
        """
        if facts.alias is not None:
            # The name is an alias: it leaves any terminal role, and the
            # new relation replaces any previous one -- only the new
            # target is recognised from now on.
            self._drop_terminal(name, qclass, rd)
            self._delete(("alias", name, qclass, rd))
            target, cname_ttl = facts.alias
            if cname_ttl:
                self._insert(("alias", name, qclass, rd), stored_at + cname_ttl,
                             12 + len(_encode_name(target)), stored_at, "alias", facts.alias)
        else:
            # A direct answer: the name is a terminal, not an alias.
            self._delete(("alias", name, qclass, rd))
        terminal = facts.terminal
        # Terminal evidence means the terminal name itself is no alias.
        self._delete(("alias", terminal, qclass, rd))
        if facts.kind == "addr":
            self._drop_type(terminal, qtype, qclass, rd)
            if facts.lifetime:
                size = sum(len(_encode_name(terminal)) + 10 + len(rdata)
                           for _, rdata in facts.payload)
                self._insert(("addr", terminal, qtype, qclass, rd),
                             stored_at + facts.lifetime, size, stored_at,
                             "addr", (facts.ra, facts.payload))
        elif facts.kind == "nodata":
            self._drop_type(terminal, qtype, qclass, rd)
            if facts.lifetime:
                self._insert(("nodata", terminal, qtype, qclass, rd),
                             stored_at + facts.lifetime, _soa_wire_size(facts.payload),
                             stored_at, "nodata", (facts.ra, facts.payload, facts.lifetime))
        else:  # "nx": the terminal name is gone for both address types
            self._drop_type(terminal, _TYPE_A, qclass, rd)
            self._drop_type(terminal, _TYPE_AAAA, qclass, rd)
            self._delete(("nx", terminal, qclass, rd))
            if facts.lifetime:
                self._insert(("nx", terminal, qclass, rd),
                             stored_at + facts.lifetime, _soa_wire_size(facts.payload),
                             stored_at, "nx", (facts.ra, facts.payload, facts.lifetime))

    def _drop_type(self, terminal, qtype, qclass, rd):
        """Forget every cached answer for one terminal name and query type."""
        self._delete(("addr", terminal, qtype, qclass, rd))
        self._delete(("nodata", terminal, qtype, qclass, rd))
        self._delete(("nx", terminal, qclass, rd))
        self._delete(("msg", terminal, qtype, qclass, rd))

    def _drop_terminal(self, name, qclass, rd):
        """A name that turned into an alias leaves its terminal role."""
        self._drop_type(name, _TYPE_A, qclass, rd)
        self._drop_type(name, _TYPE_AAAA, qclass, rd)

    def _synthesize(self, plan, query, q_end, has_edns, cap, now):
        """Build a local answer from reusable facts.

        The caller's transaction ID, question and RD bit are used; QR is
        set, RCODE and RA come from the terminal evidence, and neither
        AA nor AD is claimed.  CNAME and address TTLs age from when
        their facts were received; the SOA TTL is the negative result's
        remaining validity.
        """
        alias_entry, fact_key, fact_entry = plan
        kind = fact_key[0]
        answers = []
        authorities = []
        if alias_entry is not None:
            target, cname_ttl = alias_entry.data
            age = max(0, int(now - alias_entry.stored_at))
            wire = _encode_name(target)
            answers.append(b"\xc0\x0c" + struct.pack("!HHIH", _TYPE_CNAME, _CLASS_IN,
                                                     max(0, cname_ttl - age), len(wire)) + wire)
        if kind == "addr":
            ra, records = fact_entry.data
            age = max(0, int(now - fact_entry.stored_at))
            owner = _encode_name(fact_key[1]) if alias_entry is not None else b"\xc0\x0c"
            for ttl, rdata in records:
                answers.append(owner + struct.pack("!HHIH", fact_key[2], _CLASS_IN,
                                                   max(0, ttl - age), len(rdata)) + rdata)
            rcode = _RCODE_NOERROR
        else:
            ra, soa, lifetime = fact_entry.data
            owner, mname, rname, serial, refresh, retry, expire, minimum = soa
            age = max(0, int(now - fact_entry.stored_at))
            rdata = (_encode_name(mname) + _encode_name(rname)
                     + struct.pack("!IIIII", serial, refresh, retry, expire, minimum))
            authorities.append(_encode_name(owner)
                               + struct.pack("!HHIH", _TYPE_SOA, _CLASS_IN,
                                             max(0, lifetime - age), len(rdata)) + rdata)
            rcode = _RCODE_NXDOMAIN if kind == "nx" else _RCODE_NOERROR
        msg = bytearray(query[:2])
        msg += bytes([0x80 | (query[2] & 0x01), (0x80 if ra else 0x00) | rcode])
        msg += struct.pack("!HHHH", 1, len(answers), len(authorities), 0)
        msg += query[12:q_end]
        for record in answers + authorities:
            msg += record
        if has_edns:
            msg += b"\x00" + struct.pack("!HHIH", _TYPE_OPT, cap, 0, 0)
            struct.pack_into("!H", msg, 10, 1)
        if len(msg) > cap:
            return _truncate_message(msg, cap, q_end, has_edns)
        return msg

    def _deliver(self, stored, stored_at, query, q_end, has_edns, cap, now):
        stored_q_end, _, _, _ = _questions_end(stored)
        msg = bytearray(stored[:12])
        msg += query[12:q_end]           # caller's question, case preserved
        msg += stored[stored_q_end:]     # cached resource records
        msg[:2] = query[:2]              # caller's transaction ID
        msg[2] = (msg[2] & 0xFE) | (query[2] & 0x01)  # caller's RD bit
        _age_response(msg, max(0, int(now - stored_at)))
        if has_edns:
            msg += b"\x00" + struct.pack("!HHIH", _TYPE_OPT, cap, 0, 0)
            struct.pack_into("!H", msg, 10, struct.unpack_from("!H", msg, 10)[0] + 1)
        if len(msg) > cap:
            return _truncate_message(msg, cap, q_end, has_edns)
        msg[2] &= ~_TC_BIT & 0xFF
        return msg
