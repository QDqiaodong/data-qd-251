"""Acceptance tests for SecondaryZone.open_transfer (IXFR/AXFR downstream).

A scripted AXFR primary on loopback serves full zones; the secondary pulls
them and then serves downstream transfer streams through the real
``open_transfer`` entry point.  Every synchronization uses Events or held
sockets -- no sleeps, no public network.  Messages are analysed with the
wire parser from ``test_secondary_zone``.
"""
import struct
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dns_cache import (
    SecondaryZone, DNSBusyError, _read_rr, _encode_name,
    _TYPE_A, _TYPE_NS, _TYPE_SOA, _TYPE_TXT, _TYPE_AXFR, _TYPE_IXFR,
    _TYPE_OPT, _CLASS_IN,
)
import test_secondary_zone as fixture


# --------------------------------------------------------------------------
# Wire helpers
# --------------------------------------------------------------------------

def ixfr_query(txid, serial, *, compress_name=False, extra_trailing=b""):
    """IXFR query: single-question, one apex IN SOA in Authority."""
    head = struct.pack("!HHHHHH", txid, 0, 1, 0, 1, 0)
    q = head + _encode_name(b"lab.test") + struct.pack("!HH", _TYPE_IXFR, _CLASS_IN)
    mname = b"\xc0\x0c" if compress_name else _encode_name(b"ns1.lab.test")
    rdata = (mname + _encode_name(b"hostmaster.lab.test")
             + struct.pack("!IIIII", serial, 1, 1, 1, 1))
    return q + fixture.rr(b"lab.test", _TYPE_SOA, 300, rdata) + extra_trailing


def axfr_query(txid):
    head = struct.pack("!HHHHHH", txid, 0, 1, 0, 0, 0)
    return (head + _encode_name(b"lab.test")
            + struct.pack("!HH", _TYPE_AXFR, _CLASS_IN))


def all_records(messages):
    """Set of (owner, type, ttl, rdata) across a transfer's Answer records."""
    seen = set()
    for message in messages:
        rm = fixture.ReadMessage(message)
        for record in rm.answers:
            seen.add((record["owner"], record["type"], record["ttl"],
                      record["rdata"]))
    return seen


def zone_records(records):
    as_set = set()
    for raw in records:
        _, rr = _read_rr(raw, 0)
        as_set.add((rr.owner, rr.rtype, rr.ttl,
                    bytes(raw[rr.rdata_start:rr.rdata_end])))
    return as_set


def apply_ixfr(base_records, messages):
    """Apply a downstream IXFR payload to a known zone; return its record set.

    Every SOA in a data message replaces the zone's apex SOA; all other
    records are toggled (delete, then add) as RFC 1995 prescribes.  The
    opening/trailing current SOA just frames the transfer.
    """
    applied = zone_records(base_records)
    for message in messages:
        rm = fixture.ReadMessage(message)
        for record in rm.answers:
            key = (record["owner"], record["type"], record["ttl"],
                   record["rdata"])
            if record["type"] == _TYPE_SOA:
                old = next((k for k in applied if k[1] == _TYPE_SOA), None)
                if old is not None and old != key:
                    applied.discard(old)
                applied.add(key)
                continue
            applied.symmetric_difference_update({key})
    return applied


def owner_of(raw):
    return _read_rr(raw, 0)[1].owner


def soa_of(records):
    return next((k for k in zone_records(records) if k[1] == _TYPE_SOA), None)


# --------------------------------------------------------------------------
# Canvas
# --------------------------------------------------------------------------

class TransferTestBase(unittest.TestCase):
    def setUp(self):
        self.clock = fixture.FakeClock()
        self.primary = fixture.AXFRPrimary()
        self.addCleanup(self.primary.close)
        self.zone = SecondaryZone("lab.test", self.primary.address,
                                  clock=self.clock, timeout=5.0)

    def txid(self, number):
        return (0x4241 + number) & 0xFFFF

    def frames(self, number, records, chunk=1200):
        txid = self.txid(number)
        messages = [fixture.axfr_frame(txid, records[:chunk])]
        rest = records[chunk:]
        for start in range(0, len(rest), chunk):
            messages.append(fixture.axfr_frame(
                txid, rest[start:start + chunk], with_question=False))
        messages.append(fixture.axfr_frame(
            txid, [records[0]], with_question=False))
        return messages

    def publish(self, number, records, chunk=1200):
        self.primary.script(self.frames(number, records, chunk))
        return self.zone.refresh()


class ErrorContractTest(TransferTestBase):
    def test_state_errors_raise_runtime_before_messages(self):
        with self.assertRaises(RuntimeError):
            self.zone.open_transfer(axfr_query(1))  # never synchronized
        self.publish(1, fixture.base_records(1))
        self.clock.value = 12  # EXPIRE boundary reached
        with self.assertRaises(RuntimeError):
            self.zone.open_transfer(axfr_query(2))
        self.zone.close()
        with self.assertRaises(RuntimeError):
            self.zone.open_transfer(axfr_query(3))

    def test_malformed_ixfr_is_value_error(self):
        self.publish(1, fixture.base_records(1))
        # Truncated Authority SOA (drop the last RDATA byte).
        with self.assertRaises(ValueError):
            self.zone.open_transfer(ixfr_query(2, 1)[:-1])
        # Wrong SOA owner.
        q = struct.pack("!HHHHHH", 3, 0, 1, 0, 1, 0)
        q += _encode_name(b"lab.test") + struct.pack("!HH", _TYPE_IXFR, _CLASS_IN)
        rdata = (_encode_name(b"ns1.lab.test") + _encode_name(b"hm.lab.test")
                 + struct.pack("!IIIII", 1, 1, 1, 1, 1))
        with self.assertRaises(ValueError):
            self.zone.open_transfer(q + fixture.rr(b"other.test", _TYPE_SOA, 300, rdata))
        # Trailing bytes after the single SOA.
        with self.assertRaises(ValueError):
            self.zone.open_transfer(ixfr_query(4, 1, extra_trailing=b"\x00\x00"))

    def test_structure_and_type_checks(self):
        self.publish(1, fixture.base_records(1))
        # Non-zero flags.
        q = (struct.pack("!HHHHHH", 2, 0x0100, 1, 0, 0, 0)
             + _encode_name(b"lab.test") + struct.pack("!HH", _TYPE_AXFR, _CLASS_IN))
        with self.assertRaises(ValueError):
            self.zone.open_transfer(q)
        # Additional record present.
        with self.assertRaises(ValueError):
            self.zone.open_transfer(axfr_query(3) + fixture.rr(b"lab.test", _TYPE_OPT, 0, b""))
        # Wrong QCLASS.
        q = (struct.pack("!HHHHHH", 4, 0, 1, 0, 0, 0)
             + _encode_name(b"lab.test") + struct.pack("!HH", _TYPE_AXFR, 3))
        with self.assertRaises(ValueError):
            self.zone.open_transfer(q)
        # AXFR query carrying an Authority section.
        q = (struct.pack("!HHHHHH", 5, 0, 1, 0, 1, 0)
             + _encode_name(b"lab.test") + struct.pack("!HH", _TYPE_AXFR, _CLASS_IN))
        with self.assertRaises(ValueError):
            self.zone.open_transfer(q)
        # Oversized request.
        with self.assertRaises(ValueError):
            self.zone.open_transfer(
                struct.pack("!HHHHHH", 6, 0, 1, 0, 0, 0) + b"x" * 5000)

    def test_ixfr_serial_ordering(self):
        self.publish(1, fixture.base_records(1))
        # Same serial -> exactly one SOA.
        messages = list(self.zone.open_transfer(ixfr_query(10, 1)))
        self.assertEqual(len(messages), 1)
        self.assertEqual(fixture.ReadMessage(messages[0]).an, 1)
        # A requester strictly newer by the 32-bit test also gets only the
        # current SOA.
        messages = list(self.zone.open_transfer(ixfr_query(11, 2)))
        self.assertEqual(len(messages), 1)
        self.assertEqual(fixture.ReadMessage(messages[0]).an, 1)
        # Exactly half a circle is rejected.
        with self.assertRaises(ValueError):
            self.zone.open_transfer(ixfr_query(12, 1 + (1 << 31)))

    def test_compressed_soa_name_in_request(self):
        self.publish(1, fixture.base_records(1))
        messages = list(self.zone.open_transfer(
            ixfr_query(5, 1, compress_name=True)))
        self.assertEqual(len(messages), 1)
        self.assertEqual(fixture.ReadMessage(messages[0]).an, 1)


class FullTransferTest(TransferTestBase):
    def test_axfr_full_sequence(self):
        records = fixture.base_records(1)
        self.publish(1, records)
        messages = list(self.zone.open_transfer(axfr_query(7)))
        first = fixture.ReadMessage(messages[0])
        last = fixture.ReadMessage(messages[-1])
        self.assertEqual(first.txid, 7)
        self.assertEqual(first.flags, 0x8400)  # QR|AA, NOERROR
        self.assertEqual(first.qd, 1)
        # The question is echoed verbatim from the request.
        self.assertEqual(first.question,
                         _encode_name(b"lab.test")
                         + struct.pack("!HH", _TYPE_AXFR, _CLASS_IN))
        self.assertEqual((first.an, first.ns, first.ar), (1, 0, 0))
        self.assertEqual(first.answers[0]["type"], _TYPE_SOA)
        self.assertEqual((last.an, last.answers[0]["type"]), (1, _TYPE_SOA))
        self.assertEqual(all_records(messages), zone_records(records))
        for message in messages:
            self.assertLessEqual(len(message), 16384)

    def test_axfr_message_cap_and_rr_boundaries(self):
        soa = fixture.rr(b"lab.test", _TYPE_SOA, 300, fixture.soa_rdata(1))
        apex_ns = fixture.name_rr(b"lab.test", _TYPE_NS, 3600, b"ns1.lab.test")
        big = b"\xff" + b"x" * 255 + b"\xff" + b"x" * 255  # 512-byte TXT
        records = [soa, apex_ns]
        for index in range(100):
            records.append(fixture.rr(b"h%03d.lab.test" % index,
                                      _TYPE_TXT, 60, big))
        self.publish(1, records, chunk=45)
        messages = list(self.zone.open_transfer(axfr_query(3)))
        for message in messages:
            rm = fixture.ReadMessage(message)
            self.assertLessEqual(len(message), 16384)
            self.assertGreaterEqual(rm.an, 1)
            self.assertEqual((rm.ns, rm.ar), (0, 0))
        self.assertEqual(all_records(messages), zone_records(records))


class IncrementalHistoryTest(TransferTestBase):
    def test_ttl_only_change_is_delete_plus_add(self):
        base = fixture.base_records(4294967295)
        self.publish(1, base)
        changed = fixture.base_records(1)
        changed[3] = fixture.rr(b"*.lab.test", _TYPE_A, 120, b"\x0a\x00\x01\x01")
        self.publish(2, changed)
        step = self.zone._history[0]
        self.assertEqual((step.old_serial, step.new_serial), (4294967295, 1))
        self.assertEqual(len(step.deletions), 1)
        self.assertEqual(len(step.additions), 1)
        _, drop = _read_rr(step.deletions[0], 0)
        _, add = _read_rr(step.additions[0], 0)
        self.assertEqual((drop.owner, drop.ttl), (b"*.lab.test", 60))
        self.assertEqual((add.owner, add.ttl), (b"*.lab.test", 120))
        # A same-serial equivalent refresh adds no step and reconfirms.
        self.publish(3, changed)
        self.assertEqual(len(self.zone._history), 1)
        messages = list(self.zone.open_transfer(ixfr_query(9, 4294967295)))
        self.assertEqual(fixture.ReadMessage(messages[0]).an, 1)
        self.assertEqual(fixture.ReadMessage(messages[-1]).an, 1)
        self.assertEqual(apply_ixfr(base, messages), zone_records(changed))

    def test_ixfr_applies_two_steps_across_wrap(self):
        serial_hi = 4294967295
        self.publish(1, fixture.base_records(serial_hi))
        stage0 = fixture.base_records(0)
        stage0[3] = fixture.rr(b"*.lab.test", _TYPE_A, 120, b"\x0a\x00\x01\x01")
        self.publish(2, stage0)
        stage1 = [r for r in stage0
                  if owner_of(r) != b"leaf.branch.lab.test"]
        stage1[0] = fixture.rr(b"lab.test", _TYPE_SOA, 300,
                              fixture.soa_rdata(1))
        stage1.append(fixture.rr(b"new.lab.test", _TYPE_TXT, 30,
                                 fixture.txt_rdata(b"new")))
        self.publish(3, stage1)
        self.assertEqual(len(self.zone._history), 2)
        messages = list(self.zone.open_transfer(ixfr_query(11, serial_hi)))
        self.assertEqual(apply_ixfr(fixture.base_records(serial_hi), messages),
                         zone_records(stage1))

    def test_suffix_retained_across_four_steps(self):
        records = fixture.base_records(1)
        self.publish(1, records)
        for serial in range(2, 8):
            records = fixture.base_records(serial)
            records.append(fixture.rr(b"n%d.lab.test" % serial, _TYPE_TXT, 60,
                                      fixture.txt_rdata(b"n")))
            self.publish(serial, records)
        chain = self.zone._history
        self.assertEqual(len(chain), 4)
        self.assertEqual(chain[-1].new_serial, 7)
        self.assertEqual(chain[0].old_serial, 3)
        # Serial 4 is the base of the oldest retained step: four steps.
        messages = list(self.zone.open_transfer(ixfr_query(20, 4)))
        self.assertEqual(fixture.ReadMessage(messages[0]).an, 1)
        # Serial 2 is missing from the retained chain: full fallback.
        messages = list(self.zone.open_transfer(ixfr_query(21, 2)))
        expected = fixture.base_records(7) + [fixture.rr(
            b"n7.lab.test", _TYPE_TXT, 60, fixture.txt_rdata(b"n"))]
        self.assertEqual(all_records(messages), zone_records(expected))

    def test_oversized_step_drops_history_then_rebuilds(self):
        small = fixture.base_records(1)
        self.publish(1, small)
        small2 = fixture.base_records(2)
        small2.append(fixture.rr(b"tiny.lab.test", _TYPE_TXT, 60,
                                 fixture.txt_rdata(b"t")))
        self.publish(2, small2)
        self.assertEqual(len(self.zone._history), 1)
        # A step over 512 KiB is published but leaves no usable suffix.
        rdata = b"\xff" + b"y" * 255 + b"\xff" + b"y" * 255
        huge = [fixture.rr(b"lab.test", _TYPE_SOA, 300, fixture.soa_rdata(3)),
                fixture.name_rr(b"lab.test", _TYPE_NS, 3600, b"ns1.lab.test")]
        for index in range(3000):
            huge.append(fixture.rr(b"big%04d.lab.test" % index, _TYPE_TXT,
                                   60, rdata))
        self.publish(3, huge, chunk=100)
        self.assertEqual(self.zone._history, [])
        # Old serial 2 falls back to the full serial-3 image.
        messages = list(self.zone.open_transfer(ixfr_query(30, 2)))
        self.assertEqual(all_records(messages), zone_records(huge))
        self.assertEqual(fixture.ReadMessage(messages[0]).an, 1)
        # A later small step starts a fresh suffix on the new baseline.
        huge2 = huge + [fixture.rr(b"post.lab.test", _TYPE_TXT, 60,
                                   fixture.txt_rdata(b"p"))]
        huge2[0] = fixture.rr(b"lab.test", _TYPE_SOA, 300,
                              fixture.soa_rdata(4))
        self.publish(4, huge2, chunk=100)
        self.assertEqual(len(self.zone._history), 1)
        messages = list(self.zone.open_transfer(ixfr_query(31, 3)))
        self.assertEqual(fixture.ReadMessage(messages[0]).an, 1)
        self.assertEqual(len(messages), 3)  # SOA, one delta message, SOA


class StreamSlotTest(TransferTestBase):
    def test_two_streams_and_busy(self):
        self.publish(1, fixture.base_records(1))
        first = self.zone.open_transfer(axfr_query(1))
        second = self.zone.open_transfer(axfr_query(2))
        with self.assertRaises(DNSBusyError):
            self.zone.open_transfer(axfr_query(3))
        # A malformed request is still a ValueError, not busy.
        with self.assertRaises(ValueError):
            self.zone.open_transfer(ixfr_query(4, 1)[:-1])
        # Exhausting one stream frees its slot.
        list(first)
        third = self.zone.open_transfer(axfr_query(5))
        self.assertEqual(next(iter(third)).__class__, bytes)
        second.close()
        third.close()

    def test_close_unread_stream_frees_slot_and_ends_iteration(self):
        self.publish(1, fixture.base_records(1))
        first = self.zone.open_transfer(axfr_query(1))
        second = self.zone.open_transfer(axfr_query(2))
        second.close()
        second.close()  # idempotent
        self.assertIsNone(next(iter(second), None))  # closed -> StopIteration
        third = self.zone.open_transfer(axfr_query(3))
        self.assertEqual(next(iter(third)).__class__, bytes)
        first.close()
        third.close()
        # Both slots free again.
        self.zone.open_transfer(axfr_query(4)).close()
        self.zone.open_transfer(axfr_query(5)).close()

    def test_open_snapshot_survives_later_refresh_and_close(self):
        zone_two = fixture.base_records(2)
        self.publish(1, zone_two)
        stream = self.zone.open_transfer(axfr_query(1))  # captured at serial 2
        first = next(iter(stream))
        self.assertEqual(fixture.ReadMessage(first).an, 1)
        zone_three = fixture.base_records(3)
        zone_three.append(fixture.rr(b"late.lab.test", _TYPE_TXT, 60,
                                     fixture.txt_rdata(b"late")))
        self.publish(2, zone_three)
        self.zone.close()
        # The stream still delivers the complete serial-2 image despite the
        # later refresh, history change and zone close.
        applied = all_records([first] + list(stream))
        self.assertEqual(applied, zone_records(zone_two))

    def test_busy_survives_expiry_and_close(self):
        self.publish(1, fixture.base_records(1))
        first = self.zone.open_transfer(axfr_query(1))
        self.clock.value = 12  # expiry boundary reached
        with self.assertRaises(RuntimeError):
            self.zone.open_transfer(axfr_query(2))
        first.close()


if __name__ == "__main__":
    unittest.main()
