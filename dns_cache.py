"""A bounded UDP DNS forwarding cache with TTL-aged wire responses."""
import socket
import struct
import threading
import time
from collections import OrderedDict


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


def _validate_query(packet):
    end, name, qtype, qclass = _questions_end(packet)
    _, _, an, ns, ar = struct.unpack_from("!HHHHH", packet, 2)
    if an or ns or ar:
        raise ValueError("query resource records and EDNS are not supported")
    return end, name, qtype, qclass


def _age_response(packet, age):
    end, _, _, _ = _questions_end(packet)
    if len(packet) < end:
        raise ValueError("truncated DNS response")
    an, ns, ar = struct.unpack_from("!HHH", packet, 6)
    pos = end
    ttls = []
    for _ in range(an + ns + ar):
        pos, _ = _name_end(packet, pos)
        if pos + 10 > len(packet):
            raise ValueError("truncated resource record")
        _, _, ttl, rdlength = struct.unpack_from("!HHIH", packet, pos)
        ttl_pos = pos + 4
        pos += 10
        if pos + rdlength > len(packet):
            raise ValueError("truncated resource data")
        struct.pack_into("!I", packet, ttl_pos, max(0, ttl - age))
        ttls.append(ttl)
        pos += rdlength
    if pos != len(packet):
        raise ValueError("trailing DNS response bytes")
    return min(ttls) if ttls else 0


class DNSCache:
    def __init__(self, upstream, *, capacity=256, clock=time.monotonic, timeout=2.0):
        if capacity < 1:
            raise ValueError("capacity must be positive")
        self.upstream, self.capacity, self.clock, self.timeout = upstream, capacity, clock, timeout
        self._entries = OrderedDict()
        self._lock = threading.Lock()
        self.hits = self.misses = 0

    def resolve(self, query):
        query_end, name, qtype, qclass = _validate_query(query)
        if query[2] & 0x80 or query[2] & 0x78:
            raise ValueError("only standard DNS queries are supported")
        _, name, qtype, qclass = _questions_end(query)
        key = (name, qtype, qclass, query[2] & 1)
        now = self.clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry and entry[0] > now:
                self._entries.move_to_end(key)
                self.hits += 1
                response, stored = entry[1], entry[2]
                result = bytearray(response)
                result[:2] = query[:2]
                response_end, _, _, _ = _questions_end(result)
                if response_end != query_end:
                    raise ValueError("cached question wire length changed")
                result[12:response_end] = query[12:query_end]
                _age_response(result, max(0, int(stored - (entry[0] - now))))
                return result
            self._entries.pop(key, None)
            self.misses += 1
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(query, self.upstream)
            response, _ = sock.recvfrom(65535)
        end, response_name, response_type, response_class = _questions_end(response)
        if (len(response) < end or response[0:2] != query[0:2] or response[2] & 0x80 == 0
                or (response_name, response_type, response_class) != (name, qtype, qclass)):
            raise ValueError("upstream returned mismatched or non-response DNS packet")
        lifetime = _age_response(bytearray(response), 0) if response[3] & 0x0F == 0 else 0
        if lifetime:
            with self._lock:
                if len(self._entries) >= self.capacity:
                    oldest = min(self._entries, key=lambda k: self._entries[k][0])
                    del self._entries[oldest]
                self._entries[key] = (self.clock() + lifetime, bytes(response), lifetime)
                self._entries.move_to_end(key)
        return bytearray(response)
