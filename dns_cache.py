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
import gc
import socket
import struct
import threading
import time
from array import array
from collections import OrderedDict, deque, namedtuple
from concurrent.futures import CancelledError, TimeoutError as FutureTimeoutError

_TYPE_A = 1
_TYPE_NS = 2
_TYPE_CNAME = 5
_TYPE_SOA = 6
_TYPE_TXT = 16
_TYPE_AAAA = 28
_TYPE_OPT = 41
_TYPE_IXFR = 251
_TYPE_AXFR = 252
_CLASS_IN = 1
_RCODE_NOERROR = 0
_RCODE_SERVFAIL = 2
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


# ---------------------------------------------------------------------------
# Secondary authoritative zone: full AXFR over TCP, locally mirrored.
# ---------------------------------------------------------------------------

_AXFR_MAX_RECORDS = 65536        # RRs per transfer excluding the closing SOA
_AXFR_MAX_TOTAL_BYTES = 8 * 1024 * 1024  # decompressed RR length, same basis
_AXFR_MAX_FRAMES = 1024
_AXFR_TYPES = frozenset((_TYPE_SOA, _TYPE_NS, _TYPE_A, _TYPE_AAAA,
                         _TYPE_CNAME, _TYPE_TXT))
_SOA_FIELDS = 20                # serial/refresh/retry/expire/minimum
_SERIAL_WRAP = 1 << 32
_SERIAL_HALF = 1 << 31

# Outbound transfer history (the IXFR delta chain served to downstreams).
_IXFR_MAX_STEPS = 4
_IXFR_MAX_HISTORY_BYTES = 512 * 1024
_TRANSFER_MAX_MESSAGE = 16 * 1024
_MAX_TRANSFER_STREAMS = 2


def _normalize_origin(origin):
    """Validate a non-root ASCII DNS zone origin; return lowered labels."""
    if isinstance(origin, bytes):
        try:
            origin = origin.decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("zone origin must be ASCII") from None
    elif not isinstance(origin, str):
        raise ValueError("zone origin must be a string")
    if origin.endswith("."):
        origin = origin[:-1]
    if not origin:
        raise ValueError("zone origin must not be the root")
    labels = []
    for label in origin.split("."):
        if not label or len(label) > 63:
            raise ValueError("invalid DNS origin label")
        try:
            raw = label.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError("zone origin must be ASCII") from None
        labels.append(raw.lower())
    if sum(map(len, labels)) + len(labels) - 1 > 253:
        raise ValueError("DNS origin too long")
    return b".".join(labels)


def _valid_zone_owner(owner, origin):
    """Validate an AXFR owner against the zone; wildcard leftmost label."""
    labels = owner.split(b".")
    origin_labels = origin.split(b".")
    if len(labels) < len(origin_labels) or labels[-len(origin_labels):] != origin_labels:
        raise ValueError("AXFR owner outside the zone")
    for index, label in enumerate(labels):
        if not label or len(label) > 63:
            raise ValueError("invalid DNS owner label")
        if b"*" in label and not (index == 0 and label == b"*"):
            raise ValueError("wildcard may only be a full leftmost label")


def _name_rdata(packet, rr):
    """Decode a single-name RDATA, re-encoded without compression."""
    end, target = _name_end(packet, rr.rdata_start)
    if end != rr.rdata_end:
        raise ValueError("trailing bytes in name RDATA")
    return _encode_name(target)


def _soa_rdata_decode(packet, rr):
    """Decode an SOA RDATA into uncompressed RDATA (names re-encoded)."""
    pos, mname = _name_end(packet, rr.rdata_start)
    pos, rname = _name_end(packet, pos)
    if pos + _SOA_FIELDS != rr.rdata_end:
        raise ValueError("malformed SOA RDATA")
    return (_encode_name(mname) + _encode_name(rname)
            + bytes(packet[pos:rr.rdata_end]))


def _soa_numbers(rdata):
    # (serial, refresh, retry, expire, minimum)
    return struct.unpack_from("!IIIII", rdata, len(rdata) - _SOA_FIELDS)


def _strict_question(packet):
    """Parse the single question, rejecting any compression in its name.

    Only the question name must be uncompressed; returns
    ``(name, qtype, qclass, question_end)`` with the name lowered and
    dot-joined.
    """
    pos = 12
    labels = []
    name_len = 0
    while True:
        if pos >= len(packet):
            raise ValueError("truncated DNS question name")
        length = packet[pos]
        if length & 0xC0:
            raise ValueError("question name must not be compressed")
        pos += 1
        if length == 0:
            break
        if length > 63:
            raise ValueError("invalid DNS question label")
        if pos + length > len(packet):
            raise ValueError("truncated DNS question label")
        labels.append(packet[pos:pos + length].lower())
        name_len += length + 1
        pos += length
    if name_len > 255:
        raise ValueError("DNS question name too long")
    name = b".".join(labels)
    if pos + 4 > len(packet):
        raise ValueError("truncated DNS question")
    qtype, qclass = struct.unpack_from("!HH", packet, pos)
    return name, qtype, qclass, pos + 4


class _HistoryStep:
    """One validated old-serial -> new-serial incremental change.

    ``old_soa``/``new_soa`` are full decompressed RR bytes identifying the
    step ends; ``deletions``/``additions`` are tuples of full decompressed
    RR bytes.  ``size`` is the accounting figure used against the retained
    history budget (both SOAs plus every deleted and added RR).
    """

    __slots__ = ("old_serial", "new_serial", "size", "old_soa", "new_soa",
                 "deletions", "additions")

    def __init__(self, old_serial, new_serial, size, old_soa, new_soa,
                 deletions, additions):
        self.old_serial = old_serial
        self.new_serial = new_serial
        self.size = size
        self.old_soa = old_soa
        self.new_soa = new_soa
        self.deletions = deletions
        self.additions = additions


def _wire_rr(owner, rtype, ttl, rdata):
    """Full decompressed RR wire bytes (IN class, uncompressed owner)."""
    return (_encode_name(owner)
            + struct.pack("!HHIH", rtype, _CLASS_IN, ttl, len(rdata)) + rdata)


def _mirror_non_soa(mirror):
    """Yield decoded non-SOA (owner, type, TTL, RDATA) records."""
    blob = mirror.blob
    for index in range(len(mirror.rr_start)):
        _, rr = _read_rr(blob, mirror.rr_start[index])
        if rr.rtype == _TYPE_SOA:
            continue
        yield (rr.owner, rr.rtype, rr.ttl,
               bytes(blob[rr.rdata_start:rr.rdata_end]))


def _mirror_index(mirror):
    """Compact hash index over a mirror's canonical uncompressed RR bytes.

    Stored records already hold ``owner + type + class + TTL + RDLENGTH +
    RDATA`` uncompressed and lowercased, so two records are the same
    record iff those stored bytes are equal.  Returning a ``_HashIndex``
    bound to the mirror's own ``blob``/``rr_start`` lets a caller test a
    record from another image without materializing a Python set of every
    RR (which would cost several MiB per 65k records).
    """
    index = _HashIndex()
    blob = mirror.blob
    for position in range(len(mirror.rr_start)):
        start = mirror.rr_start[position]
        index.lookup_or_insert(bytes(blob[start:mirror._rr_end(position)])[:],
                               blob, mirror.rr_start)
    return index


class _TransferStream:
    """A lazily produced outbound zone-transfer message stream.

    Opening reserves one of the instance's two stream slots; the slot is
    released on exhaustion, on ``close()`` or when iterating raises.  The
    captured mirror and chosen result are immutable, so later refreshes,
    history eviction, expiry or ``close()`` cannot change what is served.
    Callers read and close one stream serially; it is not thread-safe.
    """

    __slots__ = ("_zone", "_messages", "_closed", "_released")

    def __init__(self, zone, messages):
        self._zone = zone
        self._messages = messages
        self._closed = False
        self._released = False

    def __iter__(self):
        return self

    def __next__(self):
        if self._closed:
            raise StopIteration
        try:
            return next(self._messages)
        except StopIteration:
            self._stop()
            raise
        except BaseException:
            self._stop()
            raise

    def _stop(self):
        self._closed = True
        if self._messages is not None:
            try:
                self._messages.close()
            except (AttributeError, ValueError):
                pass
        self._release()

    def close(self):
        """Release the slot and drop unread messages; idempotent."""
        if self._closed:
            return
        self._stop()

    def _release(self):
        if self._released:
            return
        self._released = True
        zone = self._zone
        self._zone = None
        if zone is not None:
            try:
                zone._release_transfer_stream()
            except (AttributeError, RuntimeError):
                pass


class _TransferRequest:
    """A validated AXFR/IXFR request for ``SecondaryZone.open_transfer``."""

    __slots__ = ("txid", "question", "qtype", "serial")

    def __init__(self, txid, question, qtype, serial):
        self.txid = txid
        self.question = question  # exact uncompressed question bytes
        self.qtype = qtype
        self.serial = serial      # IXFR requester's serial, None for AXFR


def _parse_transfer_query(packet, origin):
    """Validate an inbound AXFR/IXFR request against ``origin``.

    Returns a ``_TransferRequest``; structural, type or zone mismatches
    raise ``ValueError`` before any state is consulted.
    """
    if not isinstance(packet, (bytes, bytearray, memoryview)):
        raise ValueError("transfer query must be bytes")
    if len(packet) > 4096:
        raise ValueError("transfer query exceeds 4096 bytes")
    if len(packet) < 12:
        raise ValueError("truncated DNS header")
    txid, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", packet, 0)
    if flags != 0:
        raise ValueError("transfer query flags must be zero")
    if qd != 1:
        raise ValueError("transfer query must carry exactly one question")
    if an:
        raise ValueError("transfer query must have an empty Answer section")
    if ar:
        raise ValueError("transfer query must have an empty Additional section")
    name, qtype, qclass, q_end = _strict_question(packet)
    if name != origin or qclass != _CLASS_IN:
        raise ValueError("transfer query must name this zone in class IN")
    if qtype == _TYPE_AXFR:
        if ns:
            raise ValueError("AXFR query must have an empty Authority section")
        if q_end != len(packet):
            raise ValueError("trailing bytes in transfer query")
        serial = None
    elif qtype == _TYPE_IXFR:
        if ns != 1:
            raise ValueError("IXFR query must carry exactly one SOA")
        serial, end = _ixfr_request_serial(packet, q_end, origin)
        if end != len(packet):
            raise ValueError("trailing bytes in transfer query")
    else:
        raise ValueError("transfer query must be AXFR or IXFR")
    return _TransferRequest(txid, bytes(packet[12:q_end]), qtype, serial)


def _ixfr_request_serial(packet, q_end, origin):
    """Decode the single complete apex IN SOA in an IXFR request.

    Returns ``(serial, end)`` where ``end`` is the offset just past the
    record; names inside the RDATA may be legitimately compressed.
    """
    pos, owner = _name_end(packet, q_end)
    if owner != origin:
        raise ValueError("authority SOA owner must be the zone apex")
    if pos + 10 > len(packet):
        raise ValueError("truncated authority SOA")
    rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", packet, pos)
    if rtype != _TYPE_SOA or rclass != _CLASS_IN:
        raise ValueError("authority record must be an IN SOA")
    pos += 10
    if pos + rdlength > len(packet):
        raise ValueError("truncated SOA RDATA")
    rr = _RR(owner, rtype, rclass, ttl, pos, pos + rdlength)
    rdata = _soa_rdata_decode(packet, rr)
    return _soa_numbers(rdata)[0], pos + rdlength





class _HashIndex:
    """Open-addressing hash table mapping RR-wire hash -> RR index.

    Parallel packed uint32 arrays (hashes and indices), grown at roughly a
    90% load factor so a 65k-record transfer uses under 0.6 MiB instead of
    the several MiB a Python set of hashed tuples costs.  Hash collisions
    are resolved by comparing the actual stored wire RR.
    """

    __slots__ = ("hashes", "indices", "mask", "count", "capacity")

    def __init__(self):
        self.capacity = 1024
        self.hashes = array("I", [0]) * self.capacity
        self.indices = array("I", [0]) * self.capacity
        self.mask = self.capacity - 1
        self.count = 0

    def _grow(self):
        new_capacity = self.capacity * 2
        new_hashes = array("I", [0]) * new_capacity
        new_indices = array("I", [0]) * new_capacity
        new_mask = new_capacity - 1
        for slot, value in enumerate(self.hashes):
            if value == 0:
                continue
            probe = value & new_mask
            while new_hashes[probe]:
                probe = (probe + 1) & new_mask
            new_hashes[probe] = value
            new_indices[probe] = self.indices[slot]
        self.hashes = new_hashes
        self.indices = new_indices
        self.mask = new_mask
        self.capacity = new_capacity

    def lookup_or_insert(self, wire, blob, rr_start):
        """Return ``(index, existed)`` for an uncompressed wire RR."""
        wire_hash = hash(wire) & 0xFFFFFFFF or 1
        if (self.count + 1) * 10 >= self.capacity * 9:
            self._grow()
        probe = wire_hash & self.mask
        while True:
            value = self.hashes[probe]
            if value == 0:
                index = self.count
                self.count += 1
                self.hashes[probe] = wire_hash
                self.indices[probe] = index
                return index, False
            if value == wire_hash:
                existing = self.indices[probe]
                start = rr_start[existing]
                end = SecondaryZone._rr_end_static(blob, rr_start, existing)
                if bytes(blob[start:end]) == wire:
                    return existing, True
            probe = (probe + 1) & self.mask

    def lookup(self, wire, blob, rr_start):
        """Return True when an uncompressed wire RR is already present."""
        wire_hash = hash(wire) & 0xFFFFFFFF or 1
        probe = wire_hash & self.mask
        while True:
            value = self.hashes[probe]
            if value == 0:
                return False
            if value == wire_hash:
                existing = self.indices[probe]
                start = rr_start[existing]
                end = SecondaryZone._rr_end_static(blob, rr_start, existing)
                if bytes(blob[start:end]) == wire:
                    return True
            probe = (probe + 1) & self.mask


class _NameTable:
    """Packed, sorted set of DNS names with no per-name Python object.

    Each name is stored once as its uncompressed wire encoding (length-
    prefixed labels plus the root byte) in one ``bytearray``; a sorted
    uint32 array of offsets gives O(log n) membership and lookups.  Names
    are returned as freshly decoded bytes only when a query needs them.
    """

    __slots__ = ("data", "offsets")

    def __init__(self, data, offsets):
        self.data = data
        self.offsets = offsets

    class _PackedSet:
        """Open-addressing set of names kept entirely in packed storage."""

        __slots__ = ("data", "slots", "mask", "count", "capacity")

        def __init__(self):
            self.capacity = 1024
            self.data = bytearray()
            self.slots = array("I", [0]) * self.capacity
            self.mask = self.capacity - 1
            self.count = 0

        def _grow(self):
            new_capacity = self.capacity * 2
            new_slots = array("I", [0]) * new_capacity
            new_mask = new_capacity - 1
            for offset in self.slots:
                if offset == 0:
                    continue
                _, name = _name_end(self.data, offset - 1)
                probe = hash(name) & new_mask
                while new_slots[probe]:
                    probe = (probe + 1) & new_mask
                new_slots[probe] = offset
            self.slots = new_slots
            self.mask = new_mask
            self.capacity = new_capacity

        def add(self, name):
            """Insert a decoded name; no-op if already present."""
            if (self.count + 1) * 10 >= self.capacity * 7:
                self._grow()
            probe = hash(name) & self.mask
            encoded = _encode_name(name)
            while True:
                offset = self.slots[probe]
                if offset == 0:
                    new_offset = len(self.data) + 1  # +1 keeps 0 as "empty"
                    self.data += encoded
                    self.slots[probe] = new_offset
                    self.count += 1
                    return
                _, existing = _name_end(self.data, offset - 1)
                if existing == name:
                    return
                probe = (probe + 1) & self.mask

        def name_for(self, slot_value):
            _, name = _name_end(self.data, slot_value - 1)
            return name

    @classmethod
    def from_packed(cls, packed):
        # Order the occupied name offsets lexicographically by wire name.
        # The packed set's own data buffer is reused verbatim as the table
        # data (no second copy of every name); only the small offset array
        # survives.  The temporary Python int list is dropped immediately.
        offsets = [slot - 1 for slot in packed.slots if slot]
        offsets.sort(key=lambda start: _name_end(packed.data, start)[1])
        table = cls(packed.data, array("I", offsets))
        offsets.clear()
        del offsets
        return table

    def __len__(self):
        return len(self.offsets)

    def name_at(self, index):
        start = self.offsets[index]
        _, name = _name_end(self.data, start)
        return name

    def index_of(self, name):
        """Binary search by decoded (lowered dot-joined) name."""
        lo, hi = 0, len(self.offsets)
        while lo < hi:
            mid = (lo + hi) // 2
            current = self.name_at(mid)
            if current < name:
                lo = mid + 1
            else:
                hi = mid
        return lo

    def contains(self, name):
        idx = self.index_of(name)
        return idx < len(self.offsets) and self.name_at(idx) == name


class _ZoneMirror:
    """One validated zone image in fully packed storage.

    RRs live uncompressed and back-to-back in ``blob`` with packed offset,
    type and TTL arrays.  Owner names are interned once in a ``_NameTable``;
    each group (name id, type) maps through sorted packed arrays to a
    contiguous RR span.  Existence (including empty non-terminals) uses the
    same name table, so the per-zone Python-object overhead is bounded to a
    handful of arrays regardless of record count.  A refresh builds its full
    candidate before one atomic swap, so queries in flight keep serving the
    previous image to completion.
    """

    __slots__ = ("origin", "serial", "soa_ttl", "soa_rdata", "minimum",
                 "expires_at", "blob", "rr_start", "rr_type", "rr_ttl",
                 "names", "group_name", "group_type", "group_first",
                 "group_last", "delegations", "glue")

    def __init__(self, origin, soa_ttl, soa_rdata, expires_at, blob,
                 rr_start, rr_type, rr_ttl, names, group_name, group_type,
                 group_first, group_last, delegations, glue):
        self.origin = origin
        self.serial = _soa_numbers(soa_rdata)[0]
        self.soa_ttl = soa_ttl
        self.soa_rdata = soa_rdata
        self.minimum = _soa_numbers(soa_rdata)[4]
        self.expires_at = expires_at
        self.blob = blob
        self.rr_start = rr_start
        self.rr_type = rr_type
        self.rr_ttl = rr_ttl
        self.names = names
        # Parallel, sorted (name-id, type) group arrays.
        self.group_name = group_name
        self.group_type = group_type
        self.group_first = group_first
        self.group_last = group_last
        self.delegations = delegations
        self.glue = glue

    def alive(self, now):
        return now < self.expires_at

    def owner_exists(self, name):
        return self.names.contains(name)

    def _group_pos(self, name, rtype):
        """Index of the (name, rtype) group, or its insertion point."""
        name_id = self.names.index_of(name)
        lo, hi = 0, len(self.group_name)
        while lo < hi:
            mid = (lo + hi) // 2
            if (self.group_name[mid], self.group_type[mid]) < (name_id, rtype):
                lo = mid + 1
            else:
                hi = mid
        return lo

    def _group_span(self, name, rtype):
        pos = self._group_pos(name, rtype)
        if (pos < len(self.group_name)
                and self.group_type[pos] == rtype
                and self.names.name_at(self.group_name[pos]) == name):
            return self.group_first[pos], self.group_last[pos]
        return None

    def delegation_for(self, name):
        """Longest delegation point at or above ``name`` (label-wise)."""
        for point in self.delegations:
            if name == point or name.endswith(b"." + point):
                return point
        return None

    def wildcard_for(self, name):
        """The wildcard matching ``name`` from its nearest existing ancestor.

        Find the closest existing ancestor of the absent name (its nearest
        enclosing owner).  A wildcard directly below that ancestor matches
        regardless of how many labels sit between, following the rule that
        only the nearest existing ancestor's ``*`` child is tried.  If that
        ancestor has no wildcard the name is NXDOMAIN.
        """
        labels = name.split(b".")
        for cut in range(1, len(labels)):
            ancestor = b".".join(labels[cut:])
            if self.owner_exists(ancestor):
                candidate = b"*." + ancestor
                return candidate if self.owner_exists(candidate) else None
        return None

    def _rr_end(self, index):
        start = self.rr_start[index]
        name_end, _ = _name_end(self.blob, start)
        rdlength = struct.unpack_from("!H", self.blob, name_end + 8)[0]
        return name_end + 10 + rdlength

    def rr_bytes(self, index, owner_override=None):
        start = self.rr_start[index]
        name_end, _ = _name_end(self.blob, start)
        end = self._rr_end(index)
        if owner_override is None:
            return self.blob[start:end]
        return _encode_name(owner_override) + self.blob[name_end:end]

    def group_wire(self, owner, rtype, owner_override=None):
        span = self._group_span(owner, rtype)
        if span is None:
            return b""
        first, last = span
        return b"".join(self.rr_bytes(i, owner_override)
                        for i in range(first, last))

    def respond(self, name, qtype):
        """Return (kind, answers, authorities, additionals) wire sections."""
        point = self.delegation_for(name)
        if point is not None:
            return self._referral(point)
        if self.owner_exists(name):
            if self._group_span(name, _TYPE_CNAME) is not None:
                return ("positive", self.group_wire(name, _TYPE_CNAME), b"", b"")
            span = self._group_span(name, qtype)
            if span is not None:
                first, last = span
                return ("positive",
                        b"".join(self.rr_bytes(i) for i in range(first, last)),
                        b"", b"")
            return ("nodata", b"", self._soa_rr(), b"")
        wildcard = self.wildcard_for(name)
        if wildcard is None:
            return ("nxdomain", b"", self._soa_rr(), b"")
        if self._group_span(wildcard, _TYPE_CNAME) is not None:
            return ("positive",
                    self.group_wire(wildcard, _TYPE_CNAME, name), b"", b"")
        span = self._group_span(wildcard, qtype)
        if span is not None:
            first, last = span
            return ("positive",
                    b"".join(self.rr_bytes(i, name) for i in range(first, last)),
                    b"", b"")
        return ("nodata", b"", self._soa_rr(), b"")

    def _referral(self, point):
        authorities = self.group_wire(point, _TYPE_NS)
        first, last = self._group_span(point, _TYPE_NS)
        targets = []
        for index in range(first, last):
            pos = self.rr_start[index]
            pos, _ = _name_end(self.blob, pos)
            _, target = _name_end(self.blob, pos + 10)
            targets.append(target)
        glue_owners = self.glue.get(point, ())
        additionals = bytearray()
        for target in targets:
            if target not in glue_owners:
                continue
            for rtype in (_TYPE_A, _TYPE_AAAA):
                span = self._group_span(target, rtype)
                if span is not None:
                    g_first, g_last = span
                    additionals += b"".join(
                        self.rr_bytes(i) for i in range(g_first, g_last))
        return ("referral", b"", authorities, bytes(additionals))

    def _soa_rr(self):
        return (_encode_name(self.origin)
                + struct.pack("!HHIH", _TYPE_SOA, _CLASS_IN,
                              min(self.soa_ttl, self.minimum), len(self.soa_rdata))
                + self.soa_rdata)


class SecondaryZone:
    """AXFR secondary for one non-root IN class zone.

    ``refresh()`` pulls the complete zone from the primary over TCP,
    validates every frame and the zone as a whole, and only then swaps the
    served image.  In-zone questions never leave for the forwarding path:
    an unsynced, expired or closed instance yields SERVFAIL.
    """

    def __init__(self, origin, primary, *, clock=time.monotonic, timeout=2.0):
        self.origin = _normalize_origin(origin)
        self.primary = _normalize_address(primary)
        if not callable(clock):
            raise ValueError("clock must be callable")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
                or timeout <= 0:
            raise ValueError("timeout must be a positive number")
        self.clock = clock
        self.timeout = timeout
        self._lock = threading.Lock()
        self._refreshing = False
        self._closed = False
        self._mirror = None
        self._txid = 0x4241  # first refresh therefore uses 0x4242
        # Outbound IXFR history: a suffix of contiguous steps ending at the
        # current serial.  ``_history_bytes`` is their accounted total.
        self._history = []
        self._history_bytes = 0
        # Count of live outbound transfer streams (max two on one instance).
        self._streams = 0

    def _next_txid(self):
        self._txid = (self._txid + 1) & 0xFFFF
        return self._txid

    @property
    def serial(self):
        """Serial of the last successfully loaded image, even if expired."""
        mirror = self._mirror
        return None if mirror is None else mirror.serial

    def close(self):
        """Release instance resources; idempotent, never opens connections."""
        with self._lock:
            self._closed = True
            self._mirror = None
            self._history = []
            self._history_bytes = 0

    def refresh(self):
        """Run one full AXFR; return the serial that is now in effect."""
        with self._lock:
            if self._closed:
                raise RuntimeError("secondary zone is closed")
            if self._refreshing:
                raise RuntimeError("refresh already in progress")
            self._refreshing = True
        try:
            return self._do_refresh()
        finally:
            with self._lock:
                self._refreshing = False

    # -- transfer -------------------------------------------------------

    def _do_refresh(self):
        txid = self._next_txid()
        question = (_encode_name(self.origin)
                    + struct.pack("!HH", _TYPE_AXFR, _CLASS_IN))
        request = struct.pack("!HHHHHH", txid, 0x0000, 1, 0, 0, 0) + question

        # Compact candidate state.  Every distinct RR's full uncompressed
        # wire bytes live once in ``blob``; the packed arrays carry type,
        # TTL and offset (owners are decoded from the blob on demand).
        # Exact duplicates merge through an open-addressing hash table held
        # in packed arrays rather than a Python set, so no per-RR tuple,
        # set entry or owner dictionary is retained.  Raw counters enforce
        # limits before dedup.
        blob = bytearray()
        rr_type = array("B")
        rr_ttl = array("I")
        rr_start = array("I")
        dedup = _HashIndex()
        raw_count = 0
        raw_bytes = 0
        frame_count = 0
        opening = None
        closing_seen = False

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(self.primary)
            sock.sendall(struct.pack("!H", len(request)) + request)
            while not closing_seen:
                frame = self._read_frame(sock)
                frame_count += 1
                if frame_count > _AXFR_MAX_FRAMES:
                    raise ValueError("AXFR exceeds 1024 frames")
                closing_seen, raw_count, raw_bytes, opening = self._ingest_frame(
                    frame, txid, question, rr_type, rr_ttl, rr_start,
                    dedup, blob, raw_count, raw_bytes, opening)
                if raw_count > _AXFR_MAX_RECORDS:
                    raise ValueError("AXFR exceeds 65536 records")
                if raw_bytes > _AXFR_MAX_TOTAL_BYTES:
                    raise ValueError("AXFR exceeds 8 MiB of record data")
        if opening is None:
            raise ValueError("AXFR ended without a leading apex SOA")
        record_count = len(rr_start)
        # Ingestion's growing bytearray/arrays left freed heap pages
        # resident; reclaim them before the mirror build adds more.
        gc.collect()
        self._release_free_heap()
        delegations, glue = self._validate_zone(
            record_count, rr_type, rr_ttl, blob, rr_start)
        soa_ttl, soa_rdata = opening
        expire = _soa_numbers(soa_rdata)[3]
        old = self._mirror
        if old is not None:
            new_serial = _soa_numbers(soa_rdata)[0]
            diff = (new_serial - old.serial) % _SERIAL_WRAP
            if diff == 0:
                if not self._equivalent(
                        old, record_count, rr_type, rr_ttl, blob, rr_start):
                    raise ValueError("same serial with different zone content")
            elif not 1 <= diff <= _SERIAL_HALF - 1:
                raise ValueError("serial %d does not supersede %d"
                                 % (new_serial, old.serial))
        mirror = self._build_mirror(
            soa_ttl, soa_rdata, expire, blob, rr_type, rr_ttl,
            rr_start, record_count, delegations, glue)
        # The hash table is candidate-only; free it before the swap so the
        # peak never carries it alongside both mirrors.
        del dedup
        # Repeated candidate reallocations leave freed glibc heap pages
        # resident; return them so the peak RSS reflects retained mirrors.
        self._release_free_heap()
        # Compute the retained IXFR history before publishing the new image,
        # so the mirror and its chain always describe the same publication.
        history, history_bytes = self._advance_history(old, mirror)
        with self._lock:
            self._mirror = mirror
            self._history = history
            self._history_bytes = history_bytes
        return mirror.serial

    @staticmethod
    def _read_frame(sock):
        header = bytearray()
        while len(header) < 2:
            chunk = sock.recv(2 - len(header))
            if not chunk:
                raise ValueError("premature EOF reading AXFR frame length")
            header += chunk
        (length,) = struct.unpack("!H", header)
        if length == 0:
            raise ValueError("zero-length AXFR frame")
        frame = bytearray()
        while len(frame) < length:
            chunk = sock.recv(length - len(frame))
            if not chunk:
                raise ValueError("premature EOF reading AXFR frame")
            frame += chunk
        return bytes(frame)

    def _ingest_frame(self, frame, txid, question, rr_type, rr_ttl,
                      rr_start, dedup, blob, raw_count, raw_bytes, opening):
        if len(frame) < 12:
            raise ValueError("truncated AXFR message header")
        rid, flags, qd, an, ns_count, ar_count = struct.unpack_from("!HHHHHH", frame, 0)
        if rid != txid:
            raise ValueError("AXFR frame transaction ID mismatch")
        if not flags & 0x8000:
            raise ValueError("AXFR frame is not a response")
        if flags & 0x7800:
            raise ValueError("AXFR frame is not a standard query response")
        if not flags & 0x0400:
            raise ValueError("AXFR frame is not authoritative")
        if flags & 0x04:
            raise ValueError("AXFR frame must not be truncated")
        if (flags & 0x000F) != _RCODE_NOERROR:
            raise ValueError("AXFR frame RCODE is not NOERROR")
        if ns_count or ar_count:
            raise ValueError("AXFR frame must have empty Authority and "
                             "Additional sections")
        if qd not in (0, 1):
            raise ValueError("AXFR frame must carry zero or one question")
        pos = 12
        if qd == 1:
            q_end, qname, qtype, qclass = _questions_end(frame)
            if (qname, qtype, qclass) != (self.origin, _TYPE_AXFR, _CLASS_IN):
                raise ValueError("AXFR frame does not echo the AXFR question")
            if frame[q_end - len(question):q_end] != question:
                raise ValueError("AXFR frame question mismatch")
            pos = q_end
        elif opening is None:
            raise ValueError("the first AXFR frame must echo the question")
        if an == 0:
            raise ValueError("AXFR answer section is empty")
        for index in range(an):
            end, record = _read_rr(frame, pos)
            pos = end
            if record.rclass != _CLASS_IN:
                raise ValueError("only IN class records are supported")
            if record.rtype not in _AXFR_TYPES:
                raise ValueError("unsupported AXFR record type %d" % record.rtype)
            if record.rtype == _TYPE_SOA:
                rdata = _soa_rdata_decode(frame, record)
                if record.owner != self.origin:
                    raise ValueError("SOA owner must be the zone apex")
                candidate = (record.ttl, rdata)
                if opening is None:
                    if index != 0 or rr_start:
                        raise ValueError("the first AXFR record must be the apex SOA")
                    opening = candidate
                    self._store_rr(rr_type, rr_ttl, rr_start, dedup, blob,
                                   record.owner, record.rtype, record.ttl, rdata)
                    raw_count += 1
                    raw_bytes += self._rr_length(record.owner, record)
                    continue
                if candidate != opening:
                    raise ValueError("SOA may only open and close the transfer")
                if index != an - 1:
                    raise ValueError("closing SOA must be the last record in its frame")
                if pos != len(frame):
                    raise ValueError("trailing AXFR frame bytes")
                # The closing SOA ends the transfer and is not counted in
                # the record/byte budgets.
                return True, raw_count, raw_bytes, opening
            if opening is None:
                raise ValueError("the first AXFR record must be the apex SOA")
            owner = record.owner
            _valid_zone_owner(owner, self.origin)
            if record.rtype in (_TYPE_NS, _TYPE_CNAME):
                rdata = _name_rdata(frame, record)
            elif record.rtype == _TYPE_TXT:
                rdata = self._txt_rdata(frame, record)
            else:
                rdata = bytes(frame[record.rdata_start:record.rdata_end])
            self._check_rdata_shape(record.rtype, rdata)
            self._store_rr(rr_type, rr_ttl, rr_start, dedup, blob,
                           owner, record.rtype, record.ttl, rdata)
            raw_count += 1
            raw_bytes += self._rr_length(owner, record)
        if pos != len(frame):
            raise ValueError("trailing AXFR frame bytes")
        return False, raw_count, raw_bytes, opening

    @staticmethod
    def _rr_length(owner, rr):
        """Full decompressed RR length: uncompressed owner + fixed + RDATA."""
        return len(_encode_name(owner)) + 10 + (rr.rdata_end - rr.rdata_start)

    @staticmethod
    def _txt_rdata(packet, rr):
        rdata = bytes(packet[rr.rdata_start:rr.rdata_end])
        if not rdata:
            raise ValueError("TXT RDATA must contain character strings")
        pos = 0
        while pos < len(rdata):
            length = rdata[pos]
            pos += 1
            if pos + length > len(rdata):
                raise ValueError("truncated TXT character string")
            pos += length
        if pos != len(rdata) or len(rdata) > 512:
            raise ValueError("malformed TXT RDATA")
        return rdata

    @staticmethod
    def _store_rr(rr_type, rr_ttl, rr_start, dedup, blob,
                  owner, rtype, ttl, rdata):
        # Deduplicate on the fully decoded, uncompressed wire RR.  The hash
        # table retains one uint32 slot per distinct RR rather than a Python
        # set of tuples; collisions are resolved against stored wire bytes.
        wire = (_encode_name(owner)
                + struct.pack("!HHIH", rtype, _CLASS_IN, ttl, len(rdata))
                + rdata)
        index, existed = dedup.lookup_or_insert(wire, blob, rr_start)
        if existed:
            return None
        rr_start.append(len(blob))
        rr_type.append(rtype)
        rr_ttl.append(ttl)
        blob += wire
        return index

    @staticmethod
    def _rr_end_static(blob, rr_start, index):
        start = rr_start[index]
        name_end, _ = _name_end(blob, start)
        rdlength = struct.unpack_from("!H", blob, name_end + 8)[0]
        return name_end + 10 + rdlength

    @staticmethod
    def _check_rdata_shape(rtype, rdata):
        if rtype == _TYPE_A and len(rdata) != 4:
            raise ValueError("A RDATA must be 4 bytes")
        elif rtype == _TYPE_AAAA and len(rdata) != 16:
            raise ValueError("AAAA RDATA must be 16 bytes")
        elif rtype in (_TYPE_NS, _TYPE_CNAME):
            end, name = _name_end(rdata, 0)
            if end != len(rdata) or not name:
                raise ValueError("malformed name RDATA")
        elif rtype == _TYPE_SOA:
            _soa_numbers(rdata)

    def _iter_rr(self, count, rr_type, rr_ttl, blob, rr_start):
        """Yield (owner, rtype, ttl, rdata) decoding each candidate RR."""
        for index in range(count):
            start = rr_start[index]
            _, parsed = _read_rr(blob, start)
            yield (parsed.owner, rr_type[index], rr_ttl[index],
                   bytes(blob[parsed.rdata_start:parsed.rdata_end]))

    def _validate_zone(self, count, rr_type, rr_ttl, blob, rr_start):
        """Whole-zone semantic rules; raise ValueError on any conflict."""
        types_by_owner = {}
        ttl_by_group = {}
        cname_targets = {}
        soa_count = 0
        for owner, rtype, ttl, rdata in self._iter_rr(
                count, rr_type, rr_ttl, blob, rr_start):
            if rtype == _TYPE_SOA:
                soa_count += 1
                if owner != self.origin:
                    raise ValueError("SOA owner must be the zone apex")
            types_by_owner.setdefault(owner, set()).add(rtype)
            key = (owner, rtype)
            if key in ttl_by_group and ttl_by_group[key] != ttl:
                raise ValueError("inconsistent TTL within owner/type group")
            ttl_by_group[key] = ttl
            if rtype == _TYPE_CNAME:
                if key in cname_targets and cname_targets[key] != rdata:
                    raise ValueError("CNAME owner has multiple targets")
                cname_targets[key] = rdata
        if soa_count != 1:
            raise ValueError("the apex SOA must appear once inside the transfer")
        if (self.origin, _TYPE_NS) not in ttl_by_group:
            raise ValueError("zone apex must have an NS record")
        for owner, present in types_by_owner.items():
            if _TYPE_CNAME in present and len(present) > 1:
                raise ValueError("CNAME owner cannot coexist with other types")
        delegations = sorted(
            (owner for owner, present in types_by_owner.items()
             if _TYPE_NS in present and owner != self.origin),
            key=lambda name: (-name.count(b"."), name))
        for index, point in enumerate(delegations):
            if point.split(b".")[0] == b"*":
                raise ValueError("a delegation point cannot be a wildcard owner")
            for other in delegations[index + 1:]:
                if other == point or other.endswith(b"." + point) \
                        or point.endswith(b"." + other):
                    raise ValueError("delegation points cannot be nested")
        ns_targets = {}
        for owner, rtype, _, rdata in self._iter_rr(
                count, rr_type, rr_ttl, blob, rr_start):
            if rtype == _TYPE_NS and owner != self.origin:
                _, target = _name_end(rdata, 0)
                ns_targets.setdefault(owner, set()).add(target)
        glue = self._validate_glue(
            count, rr_type, rr_ttl, blob, rr_start, delegations, ns_targets)
        return delegations, glue

    def _validate_glue(self, count, rr_type, rr_ttl, blob, rr_start,
                       delegations, ns_targets):
        glue = {point: set() for point in delegations}
        if not delegations:
            return glue
        for owner, rtype, _, _ in self._iter_rr(
                count, rr_type, rr_ttl, blob, rr_start):
            if owner == self.origin or rtype == _TYPE_SOA:
                continue
            point = next((p for p in delegations
                          if owner == p or owner.endswith(b"." + p)), None)
            if point is None:
                continue
            if owner == point:
                if rtype != _TYPE_NS:
                    raise ValueError("delegation point may only hold NS records")
                continue
            # Only A/AAAA whose owner is exactly an NS target name are glue.
            if rtype not in (_TYPE_A, _TYPE_AAAA):
                raise ValueError("records below a delegation point can only be glue")
            if owner not in ns_targets.get(point, set()):
                raise ValueError("glue owner must be a target of the delegation NS")
            glue[point].add(owner)
        return glue

    def _build_mirror(self, soa_ttl, soa_rdata, expire, blob, rr_type,
                      rr_ttl, rr_start, count, delegations, glue):
        # Build the packed name table (including in-zone empty
        # non-terminals) via a packed open-addressing set, avoiding a
        # large Python set of per-owner bytes objects.
        origin_labels = self.origin.split(b".")
        packed = _NameTable._PackedSet()
        for index in range(count):
            start = rr_start[index]
            _, parsed = _read_rr(blob, start)
            packed.add(parsed.owner)
        # Snapshot the distinct owners before adding empty non-terminals, so
        # the ENT loop never re-walks names it itself inserts.
        initial = [packed.name_for(slot) for slot in packed.slots if slot]
        for name in initial:
            labels = name.split(b".")
            for cut in range(1, len(labels) - len(origin_labels) + 1):
                packed.add(b".".join(labels[cut:]))
        names = _NameTable.from_packed(packed)
        del packed, initial
        # The packed-set build and its name sort churned the heap with many
        # short-lived objects; return those pages before the group/span
        # arrays (which survive into the mirror) are allocated.
        gc.collect()
        self._release_free_heap()
        owner_ids = array("I", [0]) * count
        for index in range(count):
            start = rr_start[index]
            _, parsed = _read_rr(blob, start)
            owner_ids[index] = names.index_of(parsed.owner)
        # The owner-id scan is a second pass over every RR that allocates
        # short-lived name bytes; reclaim before the radix working set.
        gc.collect()
        self._release_free_heap()

        # Apply the radix permutation to each packed array via cycle
        # following, so only the index permutation (not four full saved
        # copies) is the extra working set.
        indices = self._radix_order(count, owner_ids, rr_type)
        self._apply_permutation(indices, rr_start, rr_type, rr_ttl, owner_ids)
        del indices
        gc.collect()
        self._release_free_heap()

        group_name = array("I")
        group_type = array("B")
        group_first = array("I")
        group_last = array("I")
        run_start = 0
        for position in range(count):
            key = (owner_ids[position], rr_type[position])
            last_in_run = (
                position + 1 == count
                or (owner_ids[position + 1], rr_type[position + 1]) != key)
            if last_in_run:
                group_name.append(key[0])
                group_type.append(key[1])
                group_first.append(run_start)
                group_last.append(position + 1)
                run_start = position + 1
        ordered_delegations = sorted(
            delegations, key=lambda name: (-name.count(b"."), name))
        glue_frozen = {point: frozenset(names_) for point, names_ in glue.items()}
        # Trim the bytearray's growth overcapacity in place (no extra full
        # copy); after the group reorder every RR lies within [0, max_end).
        last_end = 0
        for index in range(count):
            end = self._rr_end_static(blob, rr_start, index)
            if end > last_end:
                last_end = end
        del blob[last_end:]
        return _ZoneMirror(
            self.origin, soa_ttl, soa_rdata, self.clock() + expire, blob,
            rr_start, rr_type, rr_ttl, names, group_name, group_type,
            group_first, group_last, ordered_delegations, glue_frozen)

    def _equivalent(self, mirror, count, rr_type, rr_ttl, blob, rr_start):
        """Compare images ignoring order, name case and compression choices."""
        expected = set()
        for owner, rtype, ttl, rdata in self._iter_rr(
                count, rr_type, rr_ttl, blob, rr_start):
            expected.add((owner, rtype, ttl, rdata))
        actual = set()
        for index in range(len(mirror.rr_start)):
            start = mirror.rr_start[index]
            end = mirror._rr_end(index)
            _, rr = _read_rr(mirror.blob, start)
            actual.add((rr.owner, rr.rtype, rr.ttl,
                        bytes(mirror.blob[rr.rdata_start:rr.rdata_end])))
        return actual == expected

    # -- outbound IXFR history -----------------------------------------

    def _advance_history(self, old, mirror):
        """Return ``(history, bytes)`` after publishing ``mirror``.

        A same-serial refresh re-confirms validity only: the chain is kept
        as-is.  A newer serial either appends one step (the exact diff from
        ``old`` to ``mirror``) or, when the total would exceed the bound, is
        published with the longest contiguous suffix that fits -- possibly
        empty, when that one step alone is over the budget.  The suffix's
        serial distances must also sum to under 2^31 across the retained
        steps, so a chain never spans a half-circle of the serial space.
        """
        new_serial = mirror.serial
        if old is None:
            return [], 0
        if (new_serial - old.serial) % _SERIAL_WRAP == 0:
            return self._history, self._history_bytes
        step = self._diff_step(old, mirror)
        if step is None or step.size > _IXFR_MAX_HISTORY_BYTES:
            # The new step alone overflows the retained budget: publish it
            # with no usable suffix.  Later small steps start a fresh suffix
            # on the new baseline, since the chain's endpoints stay
            # contiguous by serial.
            return [], 0
        candidate = self._history + [step]
        while len(candidate) > _IXFR_MAX_STEPS:
            candidate.pop(0)
        while candidate and sum(s.size for s in candidate) \
                > _IXFR_MAX_HISTORY_BYTES:
            candidate.pop(0)
        # The retained suffix must span less than half the serial space, so
        # a requester can tell "behind" from "ahead" unambiguously across
        # the 4294967295 -> 0 wrap.  Each step's forward distance is already
        # in 1..2^31-1; their plain sum must stay under 2^31.
        span = sum((s.new_serial - s.old_serial) % _SERIAL_WRAP
                   for s in candidate)
        while candidate and span >= _SERIAL_HALF:
            span -= (candidate[0].new_serial - candidate[0].old_serial) % \
                _SERIAL_WRAP
            candidate.pop(0)
        return candidate, sum(s.size for s in candidate)

    def _diff_step(self, old, mirror):
        """Build the one-step diff from ``old``'s image to ``mirror``'s.

        Equality is decoded: owner (lowered, uncompressed), type, TTL and
        decompressed RDATA.  Both images store each distinct RR as its
        canonical uncompressed wire bytes, so a record is present iff those
        bytes are found in the other image's compact hash index.  Only a
        TTL change therefore shows up as a delete plus an add; reordered or
        duplicated records, name case and legal compression produce no
        change.  The apex SOAs are the step markers and are never treated
        as ordinary records.  Returns None once the accumulated step size
        exceeds the retained budget: such a step is never retained and
        need not be materialized to the last record.
        """
        old_soa = _wire_rr(self.origin, _TYPE_SOA, old.soa_ttl, old.soa_rdata)
        new_soa = _wire_rr(self.origin, _TYPE_SOA, mirror.soa_ttl,
                           mirror.soa_rdata)
        budget = _IXFR_MAX_HISTORY_BYTES - len(old_soa) - len(new_soa)
        old_index = _mirror_index(old)
        new_index = _mirror_index(mirror)
        added = []
        deleted = []
        size = len(old_soa) + len(new_soa)
        for image, index, other_blob, other_starts, out in (
                (mirror, old_index, old.blob, old.rr_start, added),
                (old, new_index, mirror.blob, mirror.rr_start, deleted)):
            for position in range(len(image.rr_start)):
                start = image.rr_start[position]
                _, rr = _read_rr(image.blob, start)
                if rr.rtype == _TYPE_SOA:
                    continue
                wire = bytes(image.blob[start:image._rr_end(position)])
                if index.lookup(wire, other_blob, other_starts):
                    continue
                out.append(wire)
                size += len(wire)
                if size > budget:
                    del old_index, new_index
                    return None
        del old_index, new_index
        return _HistoryStep(old.serial, mirror.serial, size, old_soa, new_soa,
                            tuple(deleted), tuple(added))

    # -- application queries -------------------------------------------

    @staticmethod
    def _apply_permutation(indices, rr_start, rr_type, rr_ttl, owner_ids):
        """Reorder all four RR arrays in place to follow ``indices``.

        Standard in-place permutation by cycle rotation: each unvisited
        position is the start of a cycle, whose values are rotated using a
        single set of temps.  ``indices`` is consumed and ends as identity.
        """
        count = len(indices)
        for start in range(count):
            target = indices[start]
            if target == start:
                continue
            save_start = rr_start[start]
            save_type = rr_type[start]
            save_ttl = rr_ttl[start]
            save_owner = owner_ids[start]
            current = start
            while indices[current] != start:
                nxt = indices[current]
                rr_start[current] = rr_start[nxt]
                rr_type[current] = rr_type[nxt]
                rr_ttl[current] = rr_ttl[nxt]
                owner_ids[current] = owner_ids[nxt]
                indices[current] = current
                current = nxt
            rr_start[current] = save_start
            rr_type[current] = save_type
            rr_ttl[current] = save_ttl
            owner_ids[current] = save_owner
            indices[current] = current

    @staticmethod
    def _radix_order(count, owner_ids, rr_type):
        """Stable packed radix sort returning RR indices ordered by
        (name id, type).  Byte passes alternate between two fixed index
        buffers and key each position through the RR its stored index names.
        """
        buffers = (array("I", range(count)), array("I", [0]) * count)
        src = 0
        counts = array("I", [0]) * 256

        def pass_byte(values, shift):
            nonlocal src
            dst = 1 - src
            for slot in range(256):
                counts[slot] = 0
            for position in range(count):
                rr_index = buffers[src][position]
                counts[(values[rr_index] >> shift) & 0xFF] += 1
            total = 0
            for slot in range(256):
                c = counts[slot]
                counts[slot] = total
                total += c
            for position in range(count):
                rr_index = buffers[src][position]
                bucket = (values[rr_index] >> shift) & 0xFF
                buffers[dst][counts[bucket]] = rr_index
                counts[bucket] += 1
            src = dst

        # Least-significant key first so the final (name-id) pass dominates:
        # one byte pass on the type, then four on the 32-bit name id.
        pass_byte(rr_type, 0)
        for shift in (0, 8, 16, 24):
            pass_byte(owner_ids, shift)
        return buffers[src]

    @staticmethod
    def _release_free_heap():
        """Best-effort glibc heap trim; harmless on platforms without it."""
        try:
            import ctypes
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            libc.malloc_trim(0)
        except (OSError, AttributeError):
            pass

    def covers(self, name, qclass):
        if qclass != _CLASS_IN:
            return False
        return name == self.origin or name.endswith(b"." + self.origin)

    def answer(self, query, q_end, name, qtype, qclass, has_edns, cap):
        """Synthesize a wire response for an in-zone question."""
        with self._lock:
            if self._closed:
                return self._servfail(query, q_end, has_edns, cap)
            mirror = self._mirror
            if mirror is None or not mirror.alive(self.clock()):
                return self._servfail(query, q_end, has_edns, cap)
            kind, answers, authorities, additionals = mirror.respond(name, qtype)
        return self._build(query, q_end, kind, answers, authorities,
                           additionals, has_edns, cap)

    def _build(self, query, q_end, kind, answers, authorities, additionals,
               has_edns, cap):
        aa = kind in ("positive", "nodata", "nxdomain")
        rcode = _RCODE_NXDOMAIN if kind == "nxdomain" else _RCODE_NOERROR
        flags = 0x8000 | 0x0080 | (0x0400 if aa else 0) | ((query[2] & 0x01) << 8) | rcode
        an = self._count_rrs(answers)
        ns = self._count_rrs(authorities)
        ar = self._count_rrs(additionals) + (1 if has_edns else 0)
        msg = bytearray(query[:2])
        msg += struct.pack("!HHHHH", flags, 1, an, ns, ar)
        msg += query[12:q_end]
        msg += answers + authorities + additionals
        if has_edns:
            msg += b"\x00" + struct.pack("!HHIH", _TYPE_OPT, cap, 0, 0)
        if len(msg) > cap:
            return _truncate_message(msg, cap, q_end, has_edns)
        return bytes(msg)

    @staticmethod
    def _count_rrs(blob):
        count = 0
        pos = 0
        while pos < len(blob):
            pos, _ = _read_rr(blob, pos)
            count += 1
        return count

    def _servfail(self, query, q_end, has_edns, cap):
        ar = 1 if has_edns else 0
        flags = 0x8000 | 0x0080 | ((query[2] & 0x01) << 8) | _RCODE_SERVFAIL
        msg = bytearray(query[:2])
        msg += struct.pack("!HHHHH", flags, 1, 0, 0, ar)
        msg += query[12:q_end]
        if has_edns:
            msg += b"\x00" + struct.pack("!HHIH", _TYPE_OPT, cap, 0, 0)
        return bytes(msg)

    # -- outbound transfer ---------------------------------------------

    def _release_transfer_stream(self):
        """Return a finished stream's slot; called by stream cleanup."""
        with self._lock:
            if self._streams > 0:
                self._streams -= 1

    def open_transfer(self, query):
        """Answer one AXFR/IXFR request from an already-open TCP connection.

        ``query`` and the yielded messages carry no TCP length prefix; the
        caller frames every message with a two-byte network-order length.
        Validation and state errors are raised before any message is
        produced; a successful call captures the served image and answer
        so later refreshes, eviction, expiry or ``close()`` cannot change
        it.  At most two streams may be outstanding on this instance.
        """
        request = _parse_transfer_query(query, self.origin)
        with self._lock:
            if self._closed:
                raise RuntimeError("secondary zone is closed")
            mirror = self._mirror
            if mirror is None or not mirror.alive(self.clock()):
                raise RuntimeError("secondary zone is not synchronized")
            # Decide deliverability first: an illegal serial (e.g. exactly
            # half the serial space) is a ValueError even when slots are
            # full, so only a legal deliverable request reports busy.
            plan = self._transfer_plan(request, mirror)
            if self._streams >= _MAX_TRANSFER_STREAMS:
                raise DNSBusyError("too many open transfer streams")
            self._streams += 1
        messages = self._serialize_transfer(request, plan, mirror)
        return _TransferStream(self, messages)

    def _transfer_plan(self, request, mirror):
        """Decide what an accepted transfer request should deliver.

        Returns ``("full", None)`` for a full AXFR-style sequence,
        ``("soa", None)`` for the lone current SOA, or
        ``("ixfr", steps)`` with the captured retained step suffix that
        starts exactly at the requester's serial.  The requester's serial
        is compared with the 32-bit serial-space order.
        """
        if request.qtype == _TYPE_AXFR:
            return "full", None
        delta = (mirror.serial - request.serial) % _SERIAL_WRAP
        if delta == _SERIAL_HALF:
            raise ValueError("IXFR serial differs by half the serial space")
        if delta == 0 or delta >= _SERIAL_HALF:
            # Equal, or the requester is strictly newer: nothing to send.
            return "soa", None
        # The requester is strictly older; find the contiguous retained
        # suffix beginning at its serial.  Any gap makes the whole answer
        # fall back to a full AXFR-style record sequence.
        history = self._history
        for index, step in enumerate(history):
            if step.old_serial == request.serial:
                return "ixfr", list(history[index:])
        return "full", None

    def _serialize_transfer(self, request, plan, mirror):
        """Yield wire messages for one captured transfer; lazily framed."""
        mode, steps = plan
        current_soa = _wire_rr(self.origin, _TYPE_SOA, mirror.soa_ttl,
                               mirror.soa_rdata)
        if mode == "soa":
            yield self._transfer_message(request, [current_soa])
            return
        if mode == "ixfr":
            records = []
            for step in steps:
                records.append(step.old_soa)
                records.extend(step.deletions)
                records.append(step.new_soa)
                records.extend(step.additions)
            yield self._transfer_message(request, [current_soa])
            for message in self._chunk_messages(request, records):
                yield message
            yield self._transfer_message(request, [current_soa])
            return
        # Full AXFR-style sequence: opening SOA, every non-SOA record of the
        # served image at its authoritative TTL, then the closing SOA.  The
        # records are re-encoded lazily so a slow reader never forces the
        # whole image into a second in-memory copy.
        records = (_wire_rr(*record) for record in _mirror_non_soa(mirror))
        yield self._transfer_message(request, [current_soa])
        for message in self._chunk_messages(request, records):
            yield message
        yield self._transfer_message(request, [current_soa])

    def _chunk_messages(self, request, records):
        """Pack complete RRs into messages under the 16 KiB transfer cap.

        Each message repeats the question, so its budget excludes the
        fixed header-plus-question overhead.  Every message carries at
        least one whole RR; names are uncompressed, so nothing in one
        message can reference a name in another.
        """
        budget = _TRANSFER_MAX_MESSAGE - 12 - len(request.question)
        pending = []
        size = 0
        for record in records:
            length = len(record)
            if pending and size + length > budget:
                yield self._transfer_message(request, pending)
                pending = []
                size = 0
            pending.append(record)
            size += length
        if pending:
            yield self._transfer_message(request, pending)

    def _transfer_message(self, request, records):
        """Build one transfer response message with the captured question."""
        flags = 0x8000 | 0x0400  # QR + AA, NOERROR, nothing else
        msg = bytearray(struct.pack("!HHHHHH", request.txid, flags, 1,
                                    len(records), 0, 0))
        msg += request.question
        for record in records:
            msg += record
        return bytes(msg)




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
                 max_active=None, max_pending=16, secondary=None):
        if capacity < 1:
            raise ValueError("capacity must be positive")
        if secondary is not None and not isinstance(secondary, SecondaryZone):
            raise ValueError("secondary must be a SecondaryZone instance")
        self.secondary = secondary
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

    def _secondary_answer(self, q_end, name, qtype, qclass, udp_size, query):
        """Answer an in-zone question from the attached SecondaryZone.

        Zone ownership is decided before any forwarding-cache lookup or
        upstream slot: an unsynced, expired or closed secondary yields a
        record-less SERVFAIL rather than leaking the name to an upstream.
        Returns None for names the zone does not own.
        """
        secondary = self.secondary
        if secondary is None or not secondary.covers(name, qclass):
            return None
        has_edns = udp_size is not None
        cap = udp_size if has_edns else _MIN_UDP_PAYLOAD
        return secondary.answer(query, q_end, name, qtype, qclass, has_edns, cap)

    def resolve(self, query):
        if self._managed:
            return self.submit(query).result(timeout=None)
        return self._resolve_legacy(query)

    def _resolve_legacy(self, query):
        q_end, name, qtype, qclass, udp_size = _validate_query(query)
        if query[2] & 0x80 or query[2] & 0x78:
            raise ValueError("only standard DNS queries are supported")
        local = self._secondary_answer(q_end, name, qtype, qclass, udp_size, query)
        if local is not None:
            return local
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
        # The secondary owns these names: answer locally at once, without
        # taking an exchange, queue or caller slot.
        local = self._secondary_answer(q_end, name, qtype, qclass, udp_size, replay)
        if local is not None:
            return DNSRequest(self, None, replay, q_end, has_edns, cap, local)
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
