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
from collections import OrderedDict, deque, namedtuple
from concurrent.futures import CancelledError, TimeoutError as FutureTimeoutError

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

# Route identity used by plain (unmanaged) mode.  Managed mode uses
# generated rules of the same shape: (suffix, address, generation).
_PLAIN_ROUTE = (None, None, 0)

# Managed-mode limits.
_MAX_ACTIVE = 16
_MAX_PENDING = 64
_MAX_ROUTES = 32
_MAX_WAITERS = 128
_MODE_KEY = object()  # key prefix for the single domain-separated tuple


class DNSBusyError(Exception):
    """Raised by submit() when managed-mode waiting capacity is exhausted.

    This covers both the pending-exchange queue (``max_pending``) and the
    number of undelivered callers (128).  An exchange that is already
    coalesced onto counts once.
    """


def _normalize_suffix(suffix):
    """Fold one ASCII DNS suffix for comparison; return its label bytes.

    The trailing dot is optional and labels compare case-insensitively.
    Empty labels (other than the optional final dot) are rejected.
    """
    if isinstance(suffix, bytes):
        try:
            suffix = suffix.decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("suffix must be ASCII") from None
    elif not isinstance(suffix, str):
        raise ValueError("suffix must be a string")
    if suffix.endswith("."):
        suffix = suffix[:-1]
    if not suffix:
        raise ValueError("suffix must not be empty")
    labels = suffix.split(".")
    wire = []
    for label in labels:
        if not label or len(label) > 63:
            raise ValueError("invalid DNS suffix label")
        try:
            raw = label.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError("suffix must be ASCII") from None
        if b"." in raw:
            raise ValueError("invalid DNS suffix label")
        wire.append(raw.lower())
    name = b".".join(wire)
    if sum(map(len, wire)) + len(wire) - 1 > 253:
        raise ValueError("DNS suffix too long")
    return name


def _normalize_address(address):
    """Validate an (IPv4 dotted string, port) upstream address."""
    if not isinstance(address, (tuple, list)) or len(address) != 2:
        raise ValueError("upstream must be an (IPv4 address, port) pair")
    host, port = address
    if not isinstance(host, str):
        raise ValueError("upstream address must be a dotted IPv4 string")
    try:
        packed = socket.inet_aton(host)
    except OSError:
        raise ValueError("invalid IPv4 address") from None
    if socket.inet_ntoa(packed) != host:
        raise ValueError("invalid IPv4 address")
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("upstream port out of range")
    return host, port


def _normalize_routes(default, zones):
    """Validate a route table; return (default, zones) with frozen suffixes."""
    default = _normalize_address(default)
    if zones is None:
        zones = {}
    try:
        items = list(zones.items())
    except AttributeError:
        raise ValueError("zones must be a suffix->address mapping") from None
    if len(items) > _MAX_ROUTES:
        raise ValueError("too many zone rules")
    normalized = {}
    for suffix, address in items:
        name = _normalize_suffix(suffix)
        if name in normalized:
            raise ValueError("duplicate zone rule after normalization")
        normalized[name] = _normalize_address(address)
    return default, normalized


def _suffix_matches(name, suffix):
    """True when suffix labels are a (possibly whole) tail of name."""
    return name == suffix or name.endswith(b"." + suffix)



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

    Passing ``max_active`` opts into managed mode: at most that many
    upstream exchanges run at once, identical misses coalesce, and
    ``replace_routes``/``close`` manage rolling route changes.  Omitting
    it keeps the historical single-upstream, one-exchange-per-call
    behaviour.
    """

    MAX_TOTAL_BYTES = 64 * 1024

    def __init__(self, upstream, *, capacity=16, clock=time.monotonic, timeout=2.0,
                 max_active=None, max_pending=16):
        if capacity < 1:
            raise ValueError("capacity must be positive")
        self.upstream, self.capacity, self.clock, self.timeout = upstream, capacity, clock, timeout
        self._entries = OrderedDict()
        self._bytes = 0
        self._lock = threading.Lock()
        self.hits = self.misses = 0
        self._managed = max_active is not None
        if not self._managed:
            # max_pending only has meaning with managed scheduling; keep
            # the historical constructor usable while still validating it.
            if not isinstance(max_pending, int) or isinstance(max_pending, bool) \
                    or not 0 <= max_pending <= _MAX_PENDING:
                raise ValueError("max_pending must be an integer from 0 to 64")
            return
        if not isinstance(max_active, int) or isinstance(max_active, bool) \
                or not 1 <= max_active <= _MAX_ACTIVE:
            raise ValueError("max_active must be an integer from 1 to 16")
        if not isinstance(max_pending, int) or isinstance(max_pending, bool) \
                or not 0 <= max_pending <= _MAX_PENDING:
            raise ValueError("max_pending must be an integer from 0 to 64")
        self.max_active, self.max_pending = max_active, max_pending
        # One condition guards the cache, the scheduler, and every route
        # generation, so a submit/cancel/replace/complete is always
        # explainable by a single lock order.
        self._cond = threading.Condition(self._lock)
        self._default = _normalize_address(upstream)
        self._zones = {}
        self._current = {}         # suffix (or None) -> live rule identity
        self._gen = 0
        self._install_rules()
        self._queue = deque()      # pending exchanges in first-wait order
        self._exchanges = {}       # (name, qtype, qclass, rd, rule) -> exchange
        self._active_exchanges = set()  # started, not yet cleaned up
        self._active = 0           # upstream exchanges holding a slot
        self._waiters = 0          # undelivered callers holding a request slot
        self._closing = False
        self._close_waiters = []   # Events for threads blocked in close()
        self._drain = None         # outstanding drain credential, if any

    # -- managed-mode rule bookkeeping ---------------------------------

    def _install_rules(self):
        """Rebuild the live rule identities from ``_default``/``_zones``.

        A rule keeps its identity only while the same suffix maps to the
        same address in consecutive tables.  Removing a rule and later
        re-adding the same address therefore produces a new identity, so
        no old fact can resurface.
        """
        previous = self._current
        current = {}
        for suffix, address in self._zones.items():
            rule = previous.get(suffix)
            if rule is None or rule[1] != address:
                self._gen += 1
                rule = (suffix, address, self._gen)
            current[suffix] = rule
        rule = previous.get(None)
        if rule is None or rule[1] != self._default:
            self._gen += 1
            rule = (None, self._default, self._gen)
        current[None] = rule
        self._current = current

    def _current_rule(self, name):
        """The rule the current table selects for ``name`` (longest suffix)."""
        best = None
        for suffix in self._zones:
            if _suffix_matches(name, suffix) and (best is None or len(suffix) > len(best)):
                best = suffix
        return self._current[best]

    def _route_still_live(self, rule):
        return self._current.get(rule[0]) is rule

    def _route_addr(self, rule):
        return rule[1]

    def resolve(self, query):
        if self._managed:
            return self.submit(query).result(timeout=None)
        return self._resolve_legacy(query)

    def _resolve_legacy(self, query):
        q_end, name, qtype, qclass, udp_size = _validate_query(query)
        if query[2] & 0x80 or query[2] & 0x78:
            raise ValueError("only standard DNS queries are supported")
        has_edns = udp_size is not None
        cap = udp_size if has_edns else _MIN_UDP_PAYLOAD
        rd = query[2] & 0x01
        reusable = qclass == _CLASS_IN and qtype in (_TYPE_A, _TYPE_AAAA)
        now = self.clock()
        plan = self._lookup_facts(name, qtype, qclass, rd, now, _PLAIN_ROUTE)
        with self._lock:
            if plan is not None and plan is not _UPSTREAM:
                self.hits += 1
                return self._synthesize(plan, query, q_end, has_edns, cap, now)
            if plan is None:
                key = self._plain_key(("msg", name, qtype, qclass, rd))
                entry = self._valid_entry(key, now)
                if entry is not None:
                    self._entries.move_to_end(key)
                    self.hits += 1
                    return self._deliver(entry.data, entry.stored_at, query, q_end, has_edns, cap, now)
            self.misses += 1
        stored, stored_at, lifetime, facts = self._fetch(self.upstream, query, q_end, name, qtype, qclass)
        if facts is not None:
            with self._lock:
                self._apply_facts(_PLAIN_ROUTE, facts, name, qtype, qclass, rd, stored_at)
        elif lifetime:
            with self._lock:
                self._insert(self._plain_key(("msg", name, qtype, qclass, rd)),
                             stored_at + lifetime, len(stored), stored_at, "msg", stored)
        return self._deliver(stored, stored_at, query, q_end, has_edns, cap, self.clock())

    def _fetch(self, address, query, q_end, name, qtype, qclass):
        upstream_query = _upstream_query(query, q_end)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(upstream_query, address)
            response, _ = sock.recvfrom(65535)
        _check_response_match(query, name, qtype, qclass, response)
        if response[2] & _TC_BIT:
            # Never forward or cache a truncated UDP packet: retry over TCP.
            response = self._tcp_exchange(address, upstream_query)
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

    def _tcp_exchange(self, address, request):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(address)
            sock.sendall(struct.pack("!H", len(request)) + request)
            (length,) = struct.unpack("!H", _recv_exactly(sock, 2))
            if not length:
                raise ValueError("upstream sent a zero-length DNS TCP frame")
            return _recv_exactly(sock, length)

    def _store(self, key, stored, stored_at, lifetime):
        with self._lock:
            self._insert(self._plain_key(key), stored_at + lifetime, len(stored),
                         stored_at, "msg", stored)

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

    @staticmethod
    def _key(route, parts):
        """Cache key namespaced by the producing route rule."""
        return (_MODE_KEY, route) + tuple(parts)

    def _plain_key(self, parts):
        return self._key(_PLAIN_ROUTE, parts)

    def _lookup_facts(self, name, qtype, qclass, rd, now, route):
        """Resolve reusable facts into a synthesis plan.

        Returns (alias_entry, fact_key, fact_entry) for a local answer,
        None when no facts cover the question (a whole-response entry
        may still apply), or _UPSTREAM when a valid alias exists but the
        terminal evidence is missing -- the caller's original question
        then goes upstream as-is; no terminal-only lookup is performed.
        All keys are scoped to ``route`` so facts never cross rules.
        """
        alias_key = self._key(route, ("alias", name, qclass, rd))
        alias_entry = self._valid_entry(alias_key, now)
        if alias_entry is not None:
            found = self._terminal_fact(route, alias_entry.data[0], qtype, qclass, rd, now)
            if found is None:
                return _UPSTREAM
            self._entries.move_to_end(alias_key)
            return alias_entry, found[0], found[1]
        found = self._terminal_fact(route, name, qtype, qclass, rd, now)
        if found is None:
            return None
        return None, found[0], found[1]

    def _local_answer(self, name, qtype, qclass, rd, reusable, query, q_end,
                      has_edns, cap, now, rule):
        """Try to answer from shared facts or a whole response.

        Returns ``(msg, pending_alias)``; ``msg`` is None when nothing is
        locally answerable.  ``pending_alias`` is True when all evidence
        is present except the terminal group, so a miss may be coalesced
        with an identical direct terminal query on the same rule.
        """
        plan = self._lookup_facts(name, qtype, qclass, rd, now, rule) if reusable else None
        if plan is not None and plan is not _UPSTREAM:
            return self._synthesize(plan, query, q_end, has_edns, cap, now), False
        if plan is None:
            key = self._key(rule, ("msg", name, qtype, qclass, rd))
            entry = self._valid_entry(key, now)
            if entry is not None:
                self._entries.move_to_end(key)
                return (self._deliver(entry.data, entry.stored_at, query, q_end,
                                      has_edns, cap, now), False)
        return None, plan is _UPSTREAM

    def _terminal_fact(self, route, terminal, qtype, qclass, rd, now):
        for key in (self._key(route, ("nx", terminal, qclass, rd)),
                    self._key(route, ("nodata", terminal, qtype, qclass, rd)),
                    self._key(route, ("addr", terminal, qtype, qclass, rd))):
            entry = self._valid_entry(key, now)
            if entry is not None:
                self._entries.move_to_end(key)
                return key, entry
        return None

    def _apply_facts(self, route, facts, name, qtype, qclass, rd, stored_at):
        """Atomically replace conflicting cached data with new evidence.

        The lock must be held.  Invalidations happen even for zero-TTL
        evidence; only positive-lifetime facts are retained.
        """
        def key(*parts):
            return self._key(route, parts)

        if facts.alias is not None:
            # The name is an alias: it leaves any terminal role, and the
            # new relation replaces any previous one -- only the new
            # target is recognised from now on.
            self._drop_terminal(route, name, qclass, rd)
            self._delete(key("alias", name, qclass, rd))
            target, cname_ttl = facts.alias
            if cname_ttl:
                self._insert(key("alias", name, qclass, rd), stored_at + cname_ttl,
                             12 + len(_encode_name(target)), stored_at, "alias", facts.alias)
        else:
            # A direct answer: the name is a terminal, not an alias.
            self._delete(key("alias", name, qclass, rd))
        terminal = facts.terminal
        # Terminal evidence means the terminal name itself is no alias.
        self._delete(key("alias", terminal, qclass, rd))
        if facts.kind == "addr":
            self._drop_type(route, terminal, qtype, qclass, rd)
            if facts.lifetime:
                size = sum(len(_encode_name(terminal)) + 10 + len(rdata)
                           for _, rdata in facts.payload)
                self._insert(key("addr", terminal, qtype, qclass, rd),
                             stored_at + facts.lifetime, size, stored_at,
                             "addr", (facts.ra, facts.payload))
        elif facts.kind == "nodata":
            self._drop_type(route, terminal, qtype, qclass, rd)
            if facts.lifetime:
                self._insert(key("nodata", terminal, qtype, qclass, rd),
                             stored_at + facts.lifetime, _soa_wire_size(facts.payload),
                             stored_at, "nodata", (facts.ra, facts.payload, facts.lifetime))
        else:  # "nx": the terminal name is gone for both address types
            self._drop_type(route, terminal, _TYPE_A, qclass, rd)
            self._drop_type(route, terminal, _TYPE_AAAA, qclass, rd)
            self._delete(key("nx", terminal, qclass, rd))
            if facts.lifetime:
                self._insert(key("nx", terminal, qclass, rd),
                             stored_at + facts.lifetime, _soa_wire_size(facts.payload),
                             stored_at, "nx", (facts.ra, facts.payload, facts.lifetime))

    def _drop_type(self, route, terminal, qtype, qclass, rd):
        """Forget every cached answer for one terminal name and query type."""
        self._delete(self._key(route, ("addr", terminal, qtype, qclass, rd)))
        self._delete(self._key(route, ("nodata", terminal, qtype, qclass, rd)))
        self._delete(self._key(route, ("nx", terminal, qclass, rd)))
        self._delete(self._key(route, ("msg", terminal, qtype, qclass, rd)))

    def _drop_terminal(self, route, name, qclass, rd):
        """A name that turned into an alias leaves its terminal role."""
        self._drop_type(route, name, _TYPE_A, qclass, rd)
        self._drop_type(route, name, _TYPE_AAAA, qclass, rd)

    def _synthesize(self, plan, query, q_end, has_edns, cap, now):
        """Build a local answer from reusable facts.

        The caller's transaction ID, question and RD bit are used; QR is
        set, RCODE and RA come from the terminal evidence, and neither
        AA nor AD is claimed.  CNAME and address TTLs age from when
        their facts were received; the SOA TTL is the negative result's
        remaining validity.
        """
        alias_entry, fact_key, fact_entry = plan
        # Keys are (_MODE_KEY, route, kind, name[, qtype], qclass, rd).
        kind = fact_key[2]
        terminal = fact_key[3]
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
            qtype = fact_key[4]
            owner = _encode_name(terminal) if alias_entry is not None else b"\xc0\x0c"
            for ttl, rdata in records:
                answers.append(owner + struct.pack("!HHIH", qtype, _CLASS_IN,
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



    # ------------------------------------------------------------------
    # Managed mode: coalesced misses, FIFO admission, route rotation.
    # ------------------------------------------------------------------

    def submit(self, query):
        """Validate and enqueue a query; return a DNSRequest immediately.

        Identical outstanding misses on the same current rule share one
        upstream exchange.  Hits are answered without taking an exchange
        or caller slot.  Raises ValueError for an invalid query and
        DNSBusyError when the pending queue or the undelivered-caller
        budget (128) is full.
        """
        if not self._managed:
            raise RuntimeError("submit requires max_active")
        q_end, name, qtype, qclass, udp_size = _validate_query(query)
        if query[2] & 0x80 or query[2] & 0x78:
            raise ValueError("only standard DNS queries are supported")
        replay = bytes(query)
        has_edns = udp_size is not None
        cap = udp_size if has_edns else _MIN_UDP_PAYLOAD
        rd = query[2] & 0x01
        reusable = qclass == _CLASS_IN and qtype in (_TYPE_A, _TYPE_AAAA)
        with self._cond:
            if self._closing:
                raise RuntimeError("cache is closing")
            now = self.clock()
            rule = self._current_rule(name)
            msg, _ = self._local_answer(
                name, qtype, qclass, rd, reusable, replay, q_end, has_edns, cap, now, rule)
            if msg is not None:
                self.hits += 1
                return DNSRequest(self, None, replay, q_end, has_edns, cap, msg)
            if self._waiters >= _MAX_WAITERS:
                raise DNSBusyError("too many undelivered callers")
            exchange = self._find_waiting(name, qtype, qclass, rd, rule)
            if exchange is None:
                # A wait place is only needed when every upstream slot is
                # busy; otherwise _pump starts this exchange immediately.
                if self._active >= self.max_active and len(self._queue) >= self.max_pending:
                    raise DNSBusyError("pending exchange queue is full")
                exchange = _Exchange(rule, name, qtype, qclass, rd, reusable,
                                     replay, q_end, has_edns, cap)
                self._exchanges[(name, qtype, qclass, rd, rule)] = exchange
                self._queue.append(exchange)
            request = DNSRequest(self, exchange, replay, q_end, has_edns, cap, None)
            exchange.requests.append(request)
            self._waiters += 1
            self.misses += 1
            self._pump()
        return request

    def _find_waiting(self, name, qtype, qclass, rd, rule):
        """An outstanding exchange on ``rule`` for the same question.

        Coalescing ignores transaction ID, question case, OPT presence
        and the caller's UDP size: all live in the per-caller replay.
        Retired exchanges are never reused by post-switch callers.
        """
        exchange = self._exchanges.get((name, qtype, qclass, rd, rule))
        if exchange is not None and exchange.state in ("pending", "active"):
            return exchange
        return None

    def _forget(self, exchange):
        """Drop the coalescing entry for an exchange, if it is still ours."""
        key = (exchange.name, exchange.qtype, exchange.qclass,
               exchange.rd, exchange.rule)
        if self._exchanges.get(key) is exchange:
            del self._exchanges[key]

    def work_counts(self):
        """(active, pending) under one consistent snapshot."""
        with self._cond:
            return self._active, len(self._queue)

    def _pump(self):
        """Start FIFO pending exchanges while upstream slots are free.

        Caller holds the lock.  Each item is re-checked against the
        current table as it reaches the head: if the queue's movement or
        another exchange filled the answer, it completes locally without
        an upstream slot.  Pending items follow the table in force now.
        """
        while self._queue and self._active < self.max_active:
            exchange = self._queue.popleft()
            if not exchange.requests:
                exchange.state = "done"
                self._forget(exchange)
                continue
            rule = self._current_rule(exchange.name)
            exchange.rule = rule
            now = self.clock()
            msg, _ = self._local_answer(
                exchange.name, exchange.qtype, exchange.qclass, exchange.rd,
                exchange.reusable, exchange.replay, exchange.q_end,
                exchange.has_edns, exchange.cap, now, rule)
            if msg is not None:
                self._complete_local(exchange, now)
                continue
            exchange.state = "active"
            self._active += 1
            self._active_exchanges.add(exchange)
            threading.Thread(target=self._worker, args=(exchange,),
                             name="dns-cache-exchange", daemon=True).start()

    def _worker(self, exchange):
        try:
            stored, stored_at, lifetime, facts = self._fetch(
                self._route_addr(exchange.rule), exchange.replay, exchange.q_end,
                exchange.name, exchange.qtype, exchange.qclass)
        except BaseException as exc:
            with self._cond:
                self._complete_exchange(exchange, None, None, exc)
                self._pump()
            return
        with self._cond:
            self._complete_exchange(exchange, stored, stored_at, None,
                                    lifetime=lifetime, facts=facts)
            self._pump()

    def _complete_local(self, exchange, now):
        """Deliver a queued exchange from shared facts; no upstream slot."""
        exchange.state = "done"
        self._forget(exchange)
        for request in exchange.requests:
            if request._event.is_set():
                continue
            try:
                msg, _ = request._local_answer(now)
            except BaseException as exc:
                request._abort(exc)
            else:
                request._answer(msg)
            self._waiters -= 1
        self.hits += 1
        self._cond.notify_all()
        self._wake_close()

    def _complete_exchange(self, exchange, stored, stored_at, exc,
                           lifetime=0, facts=None):
        """Cache the outcome if the rule is live, then deliver to callers.

        A started exchange on a live rule still updates the cache even
        if every caller cancelled.  A retired rule's late result is
        neither cached nor delivered.
        """
        exchange.state = "done"
        self._active -= 1
        self._active_exchanges.discard(exchange)
        self._forget(exchange)
        live = self._route_still_live(exchange.rule)
        if exc is None and live:
            if facts is not None:
                self._apply_facts(exchange.rule, facts, exchange.name, exchange.qtype,
                                  exchange.qclass, exchange.rd, stored_at)
            elif lifetime:
                self._insert(self._key(exchange.rule,
                                       ("msg", exchange.name, exchange.qtype,
                                        exchange.qclass, exchange.rd)),
                             stored_at + lifetime, len(stored), stored_at, "msg", stored)
        for request in exchange.requests:
            if request._event.is_set():
                continue
            if exc is not None:
                # Old upstream failures keep propagating to their callers.
                request._abort(exc)
            else:
                self._deliver_request(exchange, request, stored, stored_at)
            self._waiters -= 1
        if exchange.drain is not None:
            exchange.drain._finish()
        self._cond.notify_all()
        self._wake_close()

    def _deliver_request(self, exchange, request, stored, stored_at):
        """Answer one caller from the now-updated cache for the exchange.

        Every caller shares an exchange only when their normalised
        question matches, but each has its own transaction ID, question
        case, OPT presence and UDP cap.  After the exchange's facts are
        applied, a local lookup reproduces this caller's own wire
        response (including truncation); the representative's stored
        response is the fallback for shapes that are not reusable.
        """
        try:
            msg, _ = self._local_answer(
                request._name, request._qtype, request._qclass, request._rd,
                request._reusable, request._replay, request._q_end,
                request._has_edns, request._cap, self.clock(), exchange.rule)
        except BaseException as local_exc:
            request._abort(local_exc)
            return
        if msg is not None:
            request._answer(msg)
        else:
            request._deliver(stored, stored_at)


    def _drop_pending(self, exchange):
        """Remove an unstarted exchange whose callers all cancelled."""
        try:
            self._queue.remove(exchange)
        except ValueError:
            pass
        exchange.state = "done"
        self._forget(exchange)

    def _wake_close(self):
        if (self._close_waiters and self._active == 0 and not self._queue
                and self._waiters == 0):
            for event in self._close_waiters:
                event.set()

    def replace_routes(self, default, zones):
        """Install a new route table; return its drain credential.

        The table takes effect at once for lookups and for pending
        exchanges, whose FIFO order is preserved.  Exchanges already
        started keep their old rule and address; their late results are
        not cached and are not handed to callers that arrived after the
        switch.  The credential completes when every exchange bound to
        a removed or changed rule has released its sockets.  A second
        call while the previous drain is outstanding raises RuntimeError;
        so does any call after close() began.
        """
        if not self._managed:
            raise RuntimeError("route replacement requires managed mode")
        new_default, new_zones = _normalize_routes(default, zones)
        with self._cond:
            if self._closing:
                raise RuntimeError("cache is closing")
            if self._drain is not None and not self._drain.done():
                raise RuntimeError("previous route drain is still in progress")
            retired = set()
            for suffix, address in self._zones.items():
                if new_zones.get(suffix) != address:
                    retired.add((suffix, address))
            if new_default != self._default:
                retired.add((None, self._default))
            self._default, self._zones = new_default, dict(new_zones)
            self._install_rules()
            # Pending exchanges have not started: follow the new table,
            # keeping first-wait order.  If two pending items collapse
            # onto the same question and rule, they share one exchange.
            for exchange in list(self._queue):
                self._forget(exchange)
                exchange.rule = self._current_rule(exchange.name)
                key = (exchange.name, exchange.qtype, exchange.qclass,
                       exchange.rd, exchange.rule)
                incumbent = self._exchanges.get(key)
                if incumbent is not None and incumbent is not exchange:
                    incumbent.requests.extend(exchange.requests)
                    for request in exchange.requests:
                        request._exchange = incumbent
                    incumbent.cancelled += exchange.cancelled
                    self._queue.remove(exchange)
                    exchange.state = "done"
                else:
                    self._exchanges[key] = exchange
            drain = _Drain(self)
            for exchange in list(self._active_exchanges):
                if (exchange.rule[0], exchange.rule[1]) in retired:
                    exchange.drain = drain
                    drain._attach()
            drain._seal()
            self._drain = drain
            self._cond.notify_all()
            return drain

    def close(self):
        """Stop accepting work, then wait for accepted work to finish.

        Pending exchanges are started under the live table; every started
        exchange releases its sockets, and every caller that was not
        cancelled receives its response, before close() returns.  Safe
        to call repeatedly; concurrent callers share the wait.
        """
        if not self._managed:
            raise RuntimeError("close requires managed mode")
        with self._cond:
            self._closing = True
            event = threading.Event()
            self._close_waiters.append(event)
            self._pump()
            if self._active == 0 and not self._queue and self._waiters == 0:
                event.set()
        event.wait()


class _Exchange:
    """A coalesced miss in managed mode, shared by one or more callers.

    ``rule`` is re-selected from the live table while the exchange is
    pending and frozen when it starts.  ``state`` moves pending ->
    active -> done; an active exchange holds exactly one upstream slot
    until both UDP and any TCP socket are closed.
    """

    __slots__ = ("rule", "name", "qtype", "qclass", "rd", "reusable",
                 "replay", "q_end", "has_edns", "cap",
                 "requests", "cancelled", "state", "drain")

    def __init__(self, rule, name, qtype, qclass, rd, reusable,
                 replay, q_end, has_edns, cap):
        self.rule = rule
        self.name, self.qtype, self.qclass, self.rd = name, qtype, qclass, rd
        self.reusable = reusable
        self.replay = replay          # representative caller's query bytes
        self.q_end = q_end
        self.has_edns = has_edns
        self.cap = cap
        self.requests = []
        self.cancelled = 0            # callers that withdrew
        self.state = "pending"
        self.drain = None             # drain credential bound at switch


class DNSRequest:
    """One caller's query in managed mode.

    ``result()`` waits for (and returns) this caller's own wire response;
    a local timeout never withdraws the request.  A successful
    ``cancel()`` removes only this caller and then makes ``result()``
    raise ``CancelledError``.  Both may be called from other threads
    while a caller is waiting.
    """

    __slots__ = ("_cache", "_exchange", "_replay", "_q_end", "_has_edns",
                 "_cap", "_name", "_qtype", "_qclass", "_rd", "_reusable",
                 "_event", "_cancelled", "_cancelled_result", "_value")

    def __init__(self, cache, exchange, replay, q_end, has_edns, cap, immediate):
        self._cache = cache
        self._exchange = exchange
        self._replay = replay
        self._q_end = q_end
        self._has_edns = has_edns
        self._cap = cap
        end, name, qtype, qclass = _questions_end(replay)
        self._name, self._qtype, self._qclass = name, qtype, qclass
        self._rd = replay[2] & 0x01
        self._reusable = (qclass == _CLASS_IN and qtype in (_TYPE_A, _TYPE_AAAA))
        self._event = threading.Event()
        self._cancelled = False
        self._cancelled_result = False  # result() should raise
        self._value = None
        if immediate is not None:
            # A local hit: settled before the object is returned.
            self._value = immediate
            self._event.set()

    def result(self, timeout=None):
        """Wait at most ``timeout`` for this caller's response.

        A local timeout does not withdraw the request.  Raises
        CancelledError if this caller cancelled first.
        """
        if timeout is not None and timeout < 0:
            timeout = 0
        if not self._event.wait(timeout):
            raise FutureTimeoutError()
        if self._cancelled_result:
            raise CancelledError()
        value = self._value
        if isinstance(value, BaseException):
            raise value
        return value

    def done(self):
        return self._event.is_set()

    def cancelled(self):
        return self._cancelled

    def cancel(self):
        """Withdraw this caller only; True if it was still undelivered."""
        cache = self._cache
        with cache._cond:
            if self._cancelled or self._event.is_set():
                return False
            self._cancelled = True
            self._cancelled_result = True
            self._event.set()
            cache._waiters -= 1
            exchange = self._exchange
            if exchange is not None:
                exchange.cancelled += 1
                if exchange.cancelled == len(exchange.requests):
                    if exchange.state == "pending":
                        cache._drop_pending(exchange)
                        cache._pump()
                    # A started exchange keeps its slot until sockets close.
            cache._cond.notify_all()
            cache._wake_close()
            return True

    # -- internal, caller holds the lock -------------------------------

    def _answer(self, msg):
        if not self._cancelled:
            self._value = msg
            self._event.set()

    def _abort(self, exc):
        if not self._cancelled:
            self._value = exc
            self._event.set()

    def _deliver(self, stored, stored_at):
        """Rewrite one shared stored response for this caller's replay."""
        if self._cancelled:
            return
        try:
            msg = self._cache._deliver(stored, stored_at, self._replay, self._q_end,
                                       self._has_edns, self._cap, self._cache.clock())
        except BaseException as exc:  # never wedge a waiting caller
            self._value = exc
        else:
            self._value = msg
        self._event.set()

    def _local_answer(self, now):
        """This caller's answer from the cache under its exchange's rule."""
        rule = self._exchange.rule
        msg, _ = self._cache._local_answer(
            self._name, self._qtype, self._qclass, self._rd, self._reusable,
            self._replay, self._q_end, self._has_edns, self._cap, now, rule)
        if msg is None:
            raise ValueError("queued request could not be answered locally")
        return msg, None


class _Drain:
    """Credential completing when a switch's retired exchanges finish.

    Tracks the rules retired by identity (suffix + address + generation)
    so an unrelated live rule that merely shares an address is not part
    of it.  ``_seal()`` fixes membership; ``_finish()`` is idempotent for
    safety.  ``result()`` may be waited on from several threads at once.
    """

    def __init__(self, owner):
        self._owner = owner
        self._remaining = 0
        self._sealed = False
        self._event = threading.Event()
        self._event.set()

    def _attach(self):
        self._remaining += 1
        self._event.clear()

    def _seal(self):
        self._sealed = True
        if self._remaining == 0:
            self._event.set()

    def _finish(self):
        if self._remaining:
            self._remaining -= 1
        if self._remaining == 0:
            self._event.set()

    def done(self):
        return self._remaining == 0 and self._sealed

    def result(self, timeout=None):
        """Wait for drain completion; TimeoutError if ``timeout`` elapses."""
        if not self.done():
            if timeout is None:
                self._event.wait()
            elif not self._event.wait(max(0, timeout)):
                raise FutureTimeoutError()
        if not self.done():
            raise FutureTimeoutError()
