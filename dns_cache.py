"""A bounded UDP DNS forwarding cache with TTL-aged wire responses.

Callers may attach a single EDNS0 OPT record declaring their maximum UDP
response size (declared range 512-4096; lower values are treated as the
512 protocol floor, higher values are rejected).  The cache always asks
the upstream for the fullest answer (OPT CLASS 4096), retries the same
request over TCP when the upstream UDP response is truncated, caches
only complete validated responses, and truncates per caller at
resource-record boundaries.  Cache entries are shared by callers with
different UDP sizes: the key is the normalised question plus the RD bit.
"""
import socket
import struct
import threading
import time
from collections import OrderedDict

_TYPE_OPT = 41
_OPT_VERSION_MASK = 0x00FF0000
_MIN_UDP_PAYLOAD = 512
_MAX_UDP_PAYLOAD = 4096
_UPSTREAM_UDP_PAYLOAD = 4096
_OPT_WIRE_LEN = 11  # root owner label + TYPE + CLASS + TTL + RDLENGTH
_TC_BIT = 0x02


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


class DNSCache:
    """Forwarding DNS cache for one IPv4 upstream and single-question queries.

    Entries expire at the minimum TTL of the full cached response and are
    evicted deterministically -- earliest expiry first, ties broken by
    insertion order -- whenever the entry count would exceed ``capacity``
    (default 16) or the total cached wire bytes would exceed
    MAX_TOTAL_BYTES (64 KiB, counting only cached DNS message bytes).
    A single response larger than the byte budget is never cached.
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
        key = (name, qtype, qclass, query[2] & 1)
        now = self.clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry and entry[0] > now:
                self._entries.move_to_end(key)
                self.hits += 1
                return self._deliver(entry, query, q_end, has_edns, cap, now)
            if entry is not None:
                self._bytes -= len(entry[1])
                del self._entries[key]
            self.misses += 1
        stored, stored_at, lifetime = self._fetch(query, q_end, name, qtype, qclass)
        if lifetime:
            self._store(key, stored, stored_at, lifetime)
        return self._deliver((None, stored, stored_at), query, q_end, has_edns, cap, self.clock())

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
        kept_ar = [span for span in ar_spans if span[3] != _TYPE_OPT]
        spans = an_spans + ns_spans + kept_ar
        stored = bytearray(response[:rq_end])
        for start, end, _, _, _ in spans:
            stored += response[start:end]
        struct.pack_into("!H", stored, 10, len(kept_ar))
        ttls = [span[4] for span in spans]
        lifetime = min(ttls) if ttls and not response[3] & 0x0F else 0
        return bytes(stored), self.clock(), lifetime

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
        size = len(stored)
        if size > self.MAX_TOTAL_BYTES:
            return  # a single response larger than the budget is not cached
        with self._lock:
            old = self._entries.pop(key, None)
            if old is not None:
                self._bytes -= len(old[1])
            while self._entries and (
                    len(self._entries) >= self.capacity
                    or self._bytes + size > self.MAX_TOTAL_BYTES):
                oldest = min(self._entries, key=lambda k: self._entries[k][0])
                self._bytes -= len(self._entries[oldest][1])
                del self._entries[oldest]
            self._entries[key] = (stored_at + lifetime, stored, stored_at)
            self._bytes += size

    def _deliver(self, entry, query, q_end, has_edns, cap, now):
        _, stored, stored_at = entry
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
