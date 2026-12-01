"""Acceptance tests for SecondaryZone.refresh_incremental (inbound IXFR).

A scripted primary on loopback TCP answers AXFR for the initial full
installs and IXFR for incremental catch-ups.  Every synchronization is
driven through Events or held sockets -- no sleeps, no public network --
and observations go through the real wire entries
(``refresh``/``refresh_incremental``, ``DNSCache.resolve`` and
``open_transfer``).  The reusable fixture builders and parser live in
``test_secondary_zone``.
"""
import os
import struct
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dns_cache import (
    SecondaryZone, DNSCache, _encode_name, _read_rr,
    _questions_end, _strict_question,
    _TYPE_A, _TYPE_NS, _TYPE_SOA, _TYPE_TXT,
    _TYPE_IXFR, _TYPE_AXFR, _CLASS_IN,
)
import test_secondary_zone as fixture
from test_secondary_zone import (
    FakeClock, AXFRPrimary, ReadMessage, soa_rdata, rr, name_rr, txt_rdata,
    axfr_frame, make_query,
)

ORIGIN = b"lab.test"


# --------------------------------------------------------------------------
# IXFR wire helpers
# --------------------------------------------------------------------------

def ixfr_frame(txid, records, *, with_question=True, flags=0x8400):
    qd = 1 if with_question else 0
    msg = struct.pack("!HHHHHH", txid, flags, qd, len(records), 0, 0)
    if with_question:
        msg += _encode_name(ORIGIN) + struct.pack("!HH", _TYPE_IXFR, _CLASS_IN)
    return msg + b"".join(records)


def soa(serial, *, ttl=300, expire=100, minimum=60):
    return rr(ORIGIN, _TYPE_SOA, ttl, soa_rdata(serial, expire, minimum))


def ixfr_query(txid, serial, *, ttl=300, minimum=60, expire=100,
               mname=b"ns1.lab.test", rname=b"hostmaster.lab.test",
               compress_mname=False):
    head = struct.pack("!HHHHHH", txid, 0, 1, 0, 1, 0)
    question = (_encode_name(ORIGIN)
                + struct.pack("!HH", _TYPE_IXFR, _CLASS_IN))
    if compress_mname:
        # A legal pointer to the question's origin (offset 12); the suffix
        # "lab.test" is shared with the MNAME, so the decoded name is equal.
        mname_wire = b"\x03ns1\xc0\x0c"
    else:
        mname_wire = _encode_name(mname)
    rdata = (mname_wire + _encode_name(rname)
             + struct.pack("!IIIII", serial, 3600, 900, expire, minimum))
    return (head + question
            + rr(ORIGIN, _TYPE_SOA, ttl, rdata))


def axfr_query(txid):
    return (struct.pack("!HHHHHH", txid, 0, 1, 0, 0, 0)
            + _encode_name(ORIGIN) + struct.pack("!HH", _TYPE_AXFR, _CLASS_IN))


def records_of(message):
    pos, _, _, _ = _questions_end(message)
    an = struct.unpack_from("!H", message, 6)[0]
    out = []
    for _ in range(an):
        pos, rec = _read_rr(message, pos)
        out.append((rec.owner, rec.rtype, rec.ttl,
                    bytes(message[rec.rdata_start:rec.rdata_end])))
    return out


def zone_record_set(zone):
    mirror = zone._mirror
    return set(mirror.iter_tuples())


class IxfrTestBase(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.primary = AXFRPrimary()
        self.addCleanup(self.primary.close)
        self.zone = SecondaryZone("lab.test", self.primary.address,
                                  clock=self.clock, timeout=5.0)

    def txid(self, number):
        return (0x4241 + number) & 0xFFFF

    def axfr(self, number, records):
        txid = self.txid(number)
        self.primary.script([
            axfr_frame(txid, records),
            axfr_frame(txid, [records[0]], with_question=False),
        ])
        return self.zone.refresh()

    def cache(self):
        return DNSCache(("127.0.0.1", 1), clock=self.clock,
                        secondary=self.zone)

    def request(self, number):
        """The request recorded for the 1-based synchronization number."""
        return self.primary.requests[number - 1]


class EntryContractTest(IxfrTestBase):
    def _base(self, serial=4294967295):
        return [soa(serial),
                name_rr(ORIGIN, _TYPE_NS, 3600, b"ns1.lab.test"),
                rr(b"a.lab.test", _TYPE_A, 90, b"\x0a\x00\x00\x01"),
                rr(b"*.lab.test", _TYPE_A, 60, b"\x0a\x00\x01\x01")]

    def test_no_mirror_closed_and_mutex_reject_without_network(self):
        # No successful image yet: RuntimeError, no connection.
        with self.assertRaises(RuntimeError):
            self.zone.refresh_incremental()
        self.assertEqual(self.primary.requests, [])
        # Install, close, then refuse.
        self.axfr(1, self._base())
        self.zone.close()
        with self.assertRaises(RuntimeError):
            self.zone.refresh_incremental()
        self.assertEqual(len(self.primary.requests), 1)

    def test_full_and_incremental_refresh_are_mutex(self):
        self.axfr(1, self._base())
        gate, release = threading.Event(), threading.Event()
        # Hold an incremental exchange mid-stream: the first frame carries
        # the target SOA and the step's delete, the held second frame later
        # supplies the new SOA, the add and the closing SOA.
        old = soa(4294967295)
        new = soa(0)
        a90 = rr(b"a.lab.test", _TYPE_A, 90, b"\x0a\x00\x00\x01")
        a40 = rr(b"a.lab.test", _TYPE_A, 40, b"\x0a\x00\x00\x01")
        txid = self.txid(2)
        self.primary.script(
            [ixfr_frame(txid, [new, old, a90]),
             ixfr_frame(txid, [new, a40, new], with_question=False)],
            hold_after=1, gate=gate, release=release)
        done = threading.Event()
        result = {}

        def run():
            try:
                result["serial"] = self.zone.refresh_incremental()
            except BaseException as exc:  # pragma: no cover - diagnostic
                result["error"] = exc
            done.set()

        thread = threading.Thread(target=run)
        thread.start()
        self.assertTrue(gate.wait(3))
        before = len(self.primary.requests)
        # Both refresh kinds are refused while one is in flight, no new conn.
        with self.assertRaises(RuntimeError):
            self.zone.refresh_incremental()
        with self.assertRaises(RuntimeError):
            self.zone.refresh()
        self.assertEqual(len(self.primary.requests), before)
        release.set()
        self.assertTrue(done.wait(3))
        thread.join(3)
        self.assertEqual(result, {"serial": 0})

    def test_request_shape_single_connection_single_question(self):
        self.axfr(1, self._base())
        old = soa(4294967295)
        new = soa(0)
        a90 = rr(b"a.lab.test", _TYPE_A, 90, b"\x0a\x00\x00\x01")
        a40 = rr(b"a.lab.test", _TYPE_A, 40, b"\x0a\x00\x00\x01")
        txid = self.txid(2)
        self.primary.script([ixfr_frame(txid, [new, old, a90, new, a40, new])])
        self.assertEqual(self.zone.refresh_incremental(), 0)
        request = self.request(2)
        rm = ReadMessage(request)
        self.assertEqual(rm.qtype, _TYPE_IXFR)
        self.assertEqual((rm.flags, rm.qd, rm.an, rm.ns, rm.ar),
                         (0, 1, 0, 1, 0))
        self.assertEqual(rm.qname, ORIGIN)
        # Authority holds the local last-success apex SOA, TTL and RDATA.
        auth = rm.authorities[0]
        self.assertEqual((auth["owner"], auth["type"], auth["ttl"]),
                         (ORIGIN, _TYPE_SOA, 300))
        self.assertEqual(auth["rdata"], soa_rdata(4294967295, 100, 60))
        # Exactly one request on this exchange.
        self.assertEqual(len(self.primary.requests), 2)

    def test_axfr_style_fallback_is_value_error(self):
        self.axfr(1, self._base())
        txid = self.txid(2)
        # A non-SOA first Answer record is an AXFR-shaped fallback answer.
        fallback = [soa(4294967295),
                    rr(b"a.lab.test", _TYPE_A, 90, b"\x0a\x00\x00\x01")]
        self.primary.script([
            ixfr_frame(txid, fallback),
            ixfr_frame(txid, [soa(4294967295)], with_question=False),
        ])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        # Image and serial untouched; only the one IXFR request was sent.
        self.assertEqual(self.zone.serial, 4294967295)
        self.assertEqual(len(self.primary.requests), 2)
        self.assertEqual(ReadMessage(self.request(2)).qtype, _TYPE_IXFR)

    def test_fallback_where_step_old_soa_should_be(self):
        self.axfr(1, self._base())
        txid = self.txid(2)
        new = soa(0)
        # Target SOA then an ordinary record instead of the step's old SOA.
        bad = [new, rr(b"a.lab.test", _TYPE_A, 90, b"\x0a\x00\x00\x01")]
        self.primary.script([ixfr_frame(txid, bad)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        self.assertEqual(self.zone.serial, 4294967295)


class ConfirmationTest(IxfrTestBase):
    def _base(self):
        return [soa(4294967295, expire=50),
                name_rr(ORIGIN, _TYPE_NS, 3600, b"ns1.lab.test"),
                rr(b"a.lab.test", _TYPE_A, 90, b"\x0a\x00\x00\x01")]

    def test_equivalent_single_soa_confirms_and_restarts_expiry(self):
        self.axfr(1, self._base())
        self.clock.value = 49
        cache = self.cache()
        msg = cache.resolve(make_query(1, b"a.lab.test"))
        self.assertEqual(msg[3] & 0xF, 0)
        # Expire, then confirm with an equivalent lone SOA over IXFR.
        self.clock.value = 50
        self.assertEqual(cache.resolve(make_query(2, b"a.lab.test"))[3] & 0xF,
                         2)
        txid = self.txid(2)
        self.primary.script([ixfr_frame(txid, [soa(4294967295, expire=50)])])
        self.assertEqual(self.zone.refresh_incremental(), 4294967295)
        # Validity restarts at t=50 with EXPIRE 50: boundary t=100.
        self.clock.value = 99
        self.assertEqual(cache.resolve(make_query(3, b"a.lab.test"))[3] & 0xF,
                         0)
        self.clock.value = 100
        self.assertEqual(cache.resolve(make_query(4, b"a.lab.test"))[3] & 0xF,
                         2)

    def test_same_serial_different_content_rejected(self):
        self.axfr(1, self._base())
        txid = self.txid(2)
        different = soa(4294967295, minimum=99)  # same serial, other RDATA
        self.primary.script([ixfr_frame(txid, [different])])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        self.assertEqual(self.zone.serial, 4294967295)

    def test_confirmation_with_extra_records_is_fallback(self):
        self.axfr(1, self._base())
        txid = self.txid(2)
        frame = ixfr_frame(txid, [
            soa(4294967295, expire=50),
            rr(b"x.lab.test", _TYPE_TXT, 60, txt_rdata(b"x")),
        ])
        self.primary.script([frame])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()


class UpdateSequenceTest(IxfrTestBase):
    def _base295(self):
        return [soa(4294967295),
                name_rr(ORIGIN, _TYPE_NS, 3600, b"ns1.lab.test"),
                rr(b"a.lab.test", _TYPE_A, 90, b"\x0a\x00\x00\x01"),
                rr(b"*.lab.test", _TYPE_A, 60, b"\x0a\x00\x01\x01")]

    def _two_step_to_one(self, *, a_ttl_delete=90, closing=None):
        """295 -> 0 (TTL change) -> 1 (delegation+glue)."""
        old295 = soa(4294967295)
        new0 = soa(0)
        new1 = soa(1)
        a_old = rr(b"a.lab.test", _TYPE_A, a_ttl_delete, b"\x0a\x00\x00\x01")
        a_new = rr(b"a.lab.test", _TYPE_A, 40, b"\x0a\x00\x00\x01")
        child_ns = name_rr(b"child.lab.test", _TYPE_NS, 3600,
                           b"ns1.child.lab.test")
        glue = rr(b"ns1.child.lab.test", _TYPE_A, 3600, b"\x0a\x00\x09\x01")
        step1 = [old295, a_old, new0, a_new]
        step2 = [new0, new1, child_ns, glue, closing if closing else new1]
        return [new1] + step1, step2, (child_ns, glue)

    def test_happy_path_two_steps_wrap_and_published_semantics(self):
        self.axfr(1, fixture.base_records(4294967294))
        self.axfr(2, self._base295())  # one-step AXFR history 294->295
        old_stream = self.zone.open_transfer(axfr_query(7))
        first_old = next(iter(old_stream))

        head, tail, (child_ns, glue) = self._two_step_to_one()
        txid = self.txid(3)
        # Split across two frames, including an RR boundary between frames.
        self.primary.script([
            ixfr_frame(txid, head),
            ixfr_frame(txid, tail, with_question=False),
        ])
        self.assertEqual(self.zone.refresh_incremental(), 1)

        cache = self.cache()
        # TTL change visible through the normal DNSCache entry point.
        msg = cache.resolve(make_query(1, b"a.lab.test"))
        rm = ReadMessage(msg)
        self.assertEqual(rm.answers[0]["ttl"], 40)
        self.assertEqual(rm.answers[0]["rdata"], b"\x0a\x00\x00\x01")
        # Delegation referral: AA cleared, NS + glue present.
        msg = cache.resolve(make_query(2, b"x.child.lab.test"))
        rm = ReadMessage(msg)
        self.assertEqual(rm.rcode, 0)
        self.assertFalse(rm.flags & 0x0400)
        self.assertEqual({(r["owner"], r["type"]) for r in rm.authorities},
                         {(b"child.lab.test", _TYPE_NS)})
        self.assertEqual({(r["owner"], r["type"]) for r in rm.additionals},
                         {(b"ns1.child.lab.test", _TYPE_A)})
        # The already-open stream still serves the old publication.
        old_records = set()
        for message in [first_old] + list(old_stream):
            old_records.update(records_of(message))
        self.assertIn((b"a.lab.test", _TYPE_A, 90, b"\x0a\x00\x00\x01"),
                      old_records)
        old_stream.close()
        # History now carries the validated inbound steps including serial 0.
        serials = [(s.old_serial, s.new_serial) for s in self.zone._history]
        self.assertIn((4294967295, 0), serials)
        self.assertIn((0, 1), serials)

    def test_wrong_closing_soa_rejects_and_keeps_everything(self):
        self.axfr(1, self._base295())
        bad_close = soa(2)  # does not match the target SOA serial 1
        head, tail, _ = self._two_step_to_one(closing=bad_close)
        txid = self.txid(2)
        self.primary.script([
            ixfr_frame(txid, head),
            ixfr_frame(txid, tail, with_question=False),
        ])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        # Old TTL, serial and expiry retained.
        cache = self.cache()
        self.assertEqual(self.zone.serial, 4294967295)
        msg = cache.resolve(make_query(1, b"a.lab.test"))
        self.assertEqual(ReadMessage(msg).answers[0]["ttl"], 90)
        # No delegation appeared: wildcard still answers under child.
        msg = cache.resolve(make_query(2, b"x.child.lab.test"))
        rm = ReadMessage(msg)
        self.assertTrue(rm.flags & 0x0400)
        self.assertEqual(rm.answers[0]["owner"], b"x.child.lab.test")
        # The original EXPIRE boundary still turns the mirror to SERVFAIL.
        self.clock.value = 99
        self.assertEqual(cache.resolve(make_query(3, b"a.lab.test"))[3] & 0xF,
                         0)
        self.clock.value = 100
        self.assertEqual(cache.resolve(make_query(4, b"a.lab.test"))[3] & 0xF,
                         2)

    def test_delete_with_wrong_ttl_independently_rejected(self):
        self.axfr(1, self._base295())
        # Correct closing SOA but the delete uses TTL 39 while the live
        # record's TTL is 40... here the live a.lab.test TTL is 90, so a
        # delete claiming TTL 39 cannot hit anything.
        head, tail, _ = self._two_step_to_one(a_ttl_delete=39)
        txid = self.txid(2)
        self.primary.script([
            ixfr_frame(txid, head),
            ixfr_frame(txid, tail, with_question=False),
        ])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        self.assertEqual(self.zone.serial, 4294967295)
        cache = self.cache()
        self.assertEqual(
            ReadMessage(cache.resolve(make_query(1, b"a.lab.test")))
            .answers[0]["ttl"], 90)

    def test_closing_soa_must_be_last_record_in_its_frame(self):
        self.axfr(1, self._base295())
        old295 = soa(4294967295)
        new0 = soa(0)
        a90 = rr(b"a.lab.test", _TYPE_A, 90, b"\x0a\x00\x00\x01")
        a40 = rr(b"a.lab.test", _TYPE_A, 40, b"\x0a\x00\x00\x01")
        extra = rr(b"tail.lab.test", _TYPE_TXT, 60, txt_rdata(b"t"))
        txid = self.txid(2)
        # Closing SOA followed by another record in the same frame.
        frame = ixfr_frame(txid, [new0, old295, a90, new0, a40, new0, extra])
        self.primary.script([frame])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        self.assertEqual(self.zone.serial, 4294967295)

    def test_retry_after_failure_uses_baseline_and_no_extra_axfr(self):
        self.axfr(1, self._base295())
        bad_close = soa(2)
        head, tail, _ = self._two_step_to_one(closing=bad_close)
        txid = self.txid(2)
        self.primary.script([
            ixfr_frame(txid, head),
            ixfr_frame(txid, tail, with_question=False),
        ])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        # Retry with the correct response.
        head2, tail2, _ = self._two_step_to_one()
        txid2 = self.txid(3)
        self.primary.script([
            ixfr_frame(txid2, head2),
            ixfr_frame(txid2, tail2, with_question=False),
        ])
        self.assertEqual(self.zone.refresh_incremental(), 1)
        # Every request after the initial AXFR was an IXFR carrying the
        # 4294967295 baseline SOA; no extra full transfer was ever requested.
        self.assertEqual(len(self.primary.requests), 3)
        for request in self.primary.requests[1:]:
            rm = ReadMessage(request)
            self.assertEqual(rm.qtype, _TYPE_IXFR)
            self.assertEqual(rm.authorities[0]["type"], _TYPE_SOA)
            serial = struct.unpack_from("!I", rm.authorities[0]["rdata"],
                                        len(rm.authorities[0]["rdata"]) - 20)[0]
            self.assertEqual(serial, 4294967295)


class FrameValidationTest(IxfrTestBase):
    def _base(self, serial=10):
        return [soa(serial),
                name_rr(ORIGIN, _TYPE_NS, 3600, b"ns1.lab.test"),
                rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")]

    def _one_step(self, old=10, new=11):
        old_soa, new_soa = soa(old), soa(new)
        a1 = rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")
        a2 = rr(b"a.lab.test", _TYPE_A, 40, b"\x09\x09\x09\x09")
        return [new_soa, old_soa, a1, new_soa, a2, new_soa]

    def test_segmented_frames_and_omitted_later_questions(self):
        self.axfr(1, self._base())
        txid = self.txid(2)
        records = self._one_step()
        self.primary.script(
            [ixfr_frame(txid, records[:3]),
             ixfr_frame(txid, records[3:], with_question=False)],
            fragment=3)
        self.assertEqual(self.zone.refresh_incremental(), 11)

    def test_first_frame_must_echo_question(self):
        self.axfr(1, self._base())
        txid = self.txid(2)
        self.primary.script(
            [ixfr_frame(txid, self._one_step(), with_question=False)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()

    def test_transaction_id_and_section_checks(self):
        self.axfr(1, self._base())
        good = self._one_step()
        # Wrong txid.
        self.primary.script([ixfr_frame(7, good)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        # Non-authoritative flags.
        self.primary.script([ixfr_frame(self.txid(2), good, flags=0x8000)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        # Authority section must be empty in responses.
        txid = self.txid(2)
        msg = bytearray(ixfr_frame(txid, good))
        struct.pack_into("!H", msg, 8, 1)  # NS count = 1
        msg += rr(ORIGIN, _TYPE_NS, 60, _encode_name(b"ns1.lab.test"))
        self.primary.script([bytes(msg)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()

    def test_backward_and_half_circle_serials_rejected(self):
        self.axfr(1, self._base(10))
        # Behind (serial 9).
        behind = [soa(9), soa(10), soa(9)]
        self.primary.script([ixfr_frame(self.txid(2), behind)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        # Exactly half a circle.
        half = 10 + (1 << 31)
        wrapped = [soa(half), soa(10), soa(half)]
        self.primary.script([ixfr_frame(self.txid(2), wrapped)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        self.assertEqual(self.zone.serial, 10)

    def test_step_old_soa_must_match_running_image(self):
        self.axfr(1, self._base(10))
        bad = [soa(11), soa(9), soa(11)]  # old SOA serial != local 10
        self.primary.script([ixfr_frame(self.txid(2), bad)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()

    def test_duplicate_operation_in_segment_rejected(self):
        self.axfr(1, self._base(10))
        a1 = rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")
        a2 = rr(b"a.lab.test", _TYPE_A, 40, b"\x09\x09\x09\x09")
        # The same delete appears twice in one step.
        bad = [soa(11), soa(10), a1, a1, soa(11), a2, soa(11)]
        self.primary.script([ixfr_frame(self.txid(2), bad)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()

    def test_add_of_already_present_record_rejected(self):
        self.axfr(1, self._base(10))
        present = rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")
        # An addition that already exists (and was not deleted in the step).
        bad = [soa(11), soa(10), soa(11), present, soa(11)]
        self.primary.script([ixfr_frame(self.txid(2), bad)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()


class ZoneRuleAndBudgetTest(IxfrTestBase):
    def _apex(self, serial):
        return [soa(serial),
                name_rr(ORIGIN, _TYPE_NS, 3600, b"ns1.lab.test")]

    def test_cname_coexistence_violation_rejected(self):
        records = self._apex(10) + [
            name_rr(b"alias.lab.test", _TYPE_TXT, 60, txt_rdata(b"x"))]
        self.axfr(1, records)
        cname = name_rr(b"alias.lab.test", 5, 60, b"target.lab.test")
        bad = [soa(11), soa(10), soa(11), cname, soa(11)]
        self.primary.script([ixfr_frame(self.txid(2), bad)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()

    def test_inconsistent_group_ttl_rejected(self):
        records = self._apex(10) + [
            rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01"),
            rr(b"a.lab.test", _TYPE_A, 60, b"\x02\x02\x02\x02")]
        self.axfr(1, records)
        # Add a third A with a different TTL while the group survives.
        clash = rr(b"a.lab.test", _TYPE_A, 30, b"\x03\x03\x03\x03")
        bad = [soa(11), soa(10), soa(11), clash, soa(11)]
        self.primary.script([ixfr_frame(self.txid(2), bad)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()

    def test_delegation_glue_rules_rejected(self):
        records = self._apex(10)
        self.axfr(1, records)
        # NS at sub, plus a non-glue A record below the delegation point.
        sub_ns = name_rr(b"sub.lab.test", _TYPE_NS, 3600, b"ns.x.test")
        stray = rr(b"host.sub.lab.test", _TYPE_A, 60, b"\x0a\x0a\x0a\x0a")
        bad = [soa(11), soa(10), soa(11), sub_ns, stray, soa(11)]
        self.primary.script([ixfr_frame(self.txid(2), bad)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()

    def test_step_and_frame_budgets_enforced(self):
        records = self._apex(10) + [
            rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")]
        self.axfr(1, records)
        # Five steps exceeds the four-step inbound cap.
        frames = []
        txid = self.txid(2)
        stream = [soa(15)]
        running = 10
        for target in range(11, 16):
            stream += [soa(running), soa(target)]
            running = target
        stream.append(soa(15))
        frames.append(ixfr_frame(txid, stream))
        self.primary.script(frames)
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        self.assertEqual(self.zone.serial, 10)

    def test_payload_byte_budget_enforced_across_frames(self):
        records = self._apex(10) + [
            rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")]
        self.axfr(1, records)
        # ~1300 large TXT additions exceed the 512 KiB inbound payload while
        # each individual frame stays below the TCP 65535-byte limit.
        big = bytes([255]) + b"x" * 255 + bytes([200]) + b"y" * 200
        adds = [rr(b"h%04d.lab.test" % i, _TYPE_TXT, 60, big)
                for i in range(1300)]
        txid = self.txid(2)
        frames = [ixfr_frame(txid, [soa(11), soa(10), soa(11)])]
        for start in range(0, len(adds), 80):
            frames.append(ixfr_frame(txid, adds[start:start + 80],
                                     with_question=False))
        frames.append(ixfr_frame(txid, [soa(11)], with_question=False))
        self.primary.script(frames)
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        self.assertEqual(self.zone.serial, 10)

    def test_frame_count_budget_enforced(self):
        records = self._apex(10) + [
            rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")]
        self.axfr(1, records)
        txid = self.txid(2)
        frames = [ixfr_frame(txid, [soa(11), soa(10), soa(11)])]
        # 1024 further data frames plus the closing frame exceed 1024 total.
        for i in range(1023):
            frames.append(ixfr_frame(
                txid, [rr(b"z%04d.lab.test" % i, _TYPE_TXT, 60,
                          txt_rdata(b"x"))],
                with_question=False))
        frames.append(ixfr_frame(txid, [soa(11)], with_question=False))
        self.primary.script(frames)
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        self.assertEqual(self.zone.serial, 10)


class StaleBaselineRecoveryTest(IxfrTestBase):
    def test_incremental_revives_an_expired_mirror(self):
        records = [soa(10, expire=50),
                   name_rr(ORIGIN, _TYPE_NS, 3600, b"ns1.lab.test"),
                   rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")]
        self.axfr(1, records)
        cache = self.cache()
        self.clock.value = 50  # expired
        self.assertEqual(cache.resolve(make_query(1, b"a.lab.test"))[3] & 0xF,
                         2)
        # An incremental update on the stale-but-retained baseline revives it.
        old = soa(10, expire=50)
        new = soa(11, expire=50)
        a60 = rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")
        a40 = rr(b"a.lab.test", _TYPE_A, 40, b"\x01\x01\x01\x01")
        self.primary.script(
            [ixfr_frame(self.txid(2), [new, old, a60, new, a40, new])])
        self.assertEqual(self.zone.refresh_incremental(), 11)
        self.assertEqual(cache.resolve(make_query(2, b"a.lab.test"))[3] & 0xF,
                         0)
        # New EXPIRE runs from the completion instant (t=50): boundary t=100.
        self.clock.value = 99
        self.assertEqual(cache.resolve(make_query(3, b"a.lab.test"))[3] & 0xF,
                         0)
        self.clock.value = 100
        self.assertEqual(cache.resolve(make_query(4, b"a.lab.test"))[3] & 0xF,
                         2)

    def test_failure_on_expired_baseline_keeps_servfail(self):
        records = [soa(10, expire=50),
                   name_rr(ORIGIN, _TYPE_NS, 3600, b"ns1.lab.test"),
                   rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")]
        self.axfr(1, records)
        self.clock.value = 50
        cache = self.cache()
        # A deletion that cannot match keeps the expired mirror expired.
        wrong_ttl = rr(b"a.lab.test", _TYPE_A, 39, b"\x01\x01\x01\x01")
        bad = [soa(11, expire=50), soa(10, expire=50), wrong_ttl,
               soa(11, expire=50)]
        self.primary.script([ixfr_frame(self.txid(2), bad)])
        with self.assertRaises(ValueError):
            self.zone.refresh_incremental()
        self.assertEqual(self.zone.serial, 10)
        self.assertEqual(cache.resolve(make_query(1, b"a.lab.test"))[3] & 0xF,
                         2)


class MatchBaseTest(IxfrTestBase):
    def setUp(self):
        super().setUp()
        # serial 10 -> 11 with one TTL change, so serial-10 is a viable base.
        records = [soa(10),
                   name_rr(ORIGIN, _TYPE_NS, 3600, b"ns1.lab.test"),
                   rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")]
        self.axfr(1, records)
        old = soa(10)
        new = soa(11)
        a60 = rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")
        a40 = rr(b"a.lab.test", _TYPE_A, 40, b"\x01\x01\x01\x01")
        txid = self.txid(2)
        self.primary.script([ixfr_frame(txid, [new, old, a60, new, a40, new])])
        self.zone.refresh_incremental()

    def test_matching_base_delivers_only_the_increment(self):
        stream = self.zone.open_transfer(ixfr_query(9, 10), match_base=True)
        messages = list(stream)
        # Opening SOA, one delta frame, closing SOA.
        self.assertEqual([len(records_of(m)) for m in messages], [1, 4, 1])
        # Applied to a serial-10 downstream image it yields the full new zone.
        applied = self._apply(messages, baseline_serial=10)
        self.assertEqual(applied, zone_record_set(self.zone))

    def test_rdata_mismatch_same_serial_forces_full_in_strict_mode(self):
        # Same serial 10 but MINIMUM changed: strict mode must fall back to
        # the full zone while keeping the IXFR question in the first frame.
        stream = self.zone.open_transfer(
            ixfr_query(10, 10, minimum=77), match_base=True)
        messages = list(stream)
        qname, qtype, _, _ = _strict_question(messages[0])
        self.assertEqual(qtype, _TYPE_IXFR)
        full = set()
        for message in messages:
            full.update(records_of(message))
        self.assertEqual(full, zone_record_set(self.zone))

    def test_default_call_still_uses_serial_only(self):
        stream = self.zone.open_transfer(ixfr_query(11, 10, minimum=77))
        messages = list(stream)
        self.assertEqual([len(records_of(m)) for m in messages], [1, 4, 1])

    def test_ttl_and_compression_ignored_in_strict_comparison(self):
        # Different request SOA TTL and a compressed MNAME still match, since
        # only decoded RDATA fields participate in eligibility.  The strict
        # answer carries the increment (no full-zone NS record), while a
        # mismatched baseline forces a full fallback containing the apex NS.
        incr = list(self.zone.open_transfer(
            ixfr_query(12, 10, ttl=1, compress_mname=True), match_base=True))
        incr_records = set()
        for message in incr:
            incr_records.update(records_of(message))
        self.assertNotIn((b"lab.test", _TYPE_NS, 3600,
                          _encode_name(b"ns1.lab.test")), incr_records)
        full = list(self.zone.open_transfer(
            ixfr_query(13, 10, minimum=77), match_base=True))
        full_records = set()
        for message in full:
            full_records.update(records_of(message))
        self.assertIn((b"lab.test", _TYPE_NS, 3600,
                       _encode_name(b"ns1.lab.test")), full_records)

    def _apply(self, messages, *, baseline_serial):
        """RFC 1995 toggle application against the serial-10 base image."""
        base = set()
        # Reconstruct the serial-10 image from the retained step's old side.
        step = self.zone._history[-1]
        # Start from the current image and reverse the single step.
        current = set(zone_record_set(self.zone))
        for wire in step.additions:
            _, r = _read_rr(wire, 0)
            current.discard((r.owner, r.rtype, r.ttl,
                             bytes(wire[r.rdata_start:r.rdata_end])))
        for wire in step.deletions:
            _, r = _read_rr(wire, 0)
            current.add((r.owner, r.rtype, r.ttl,
                         bytes(wire[r.rdata_start:r.rdata_end])))
        applied = set(current)
        for message in messages:
            for owner, rtype, ttl, rdata in records_of(message):
                key = (owner, rtype, ttl, rdata)
                if rtype == _TYPE_SOA:
                    applied = {k for k in applied if k[1] != _TYPE_SOA}
                    applied.add(key)
                else:
                    applied.symmetric_difference_update({key})
        return applied


class StrictConfirmationAtBoundaryTest(IxfrTestBase):
    def test_equivalent_soa_at_expiry_boundary_reopens_service(self):
        records = [soa(10, expire=50),
                   name_rr(ORIGIN, _TYPE_NS, 3600, b"ns1.lab.test"),
                   rr(b"a.lab.test", _TYPE_A, 60, b"\x01\x01\x01\x01")]
        self.axfr(1, records)
        self.clock.value = 50  # exactly the expiry boundary
        cache = self.cache()
        self.assertEqual(cache.resolve(make_query(1, b"a.lab.test"))[3] & 0xF,
                         2)
        # An equivalent single-SOA IXFR with matching baseline RDATA.
        self.primary.script([ixfr_frame(self.txid(2), [soa(10, expire=50)])])
        self.assertEqual(self.zone.refresh_incremental(), 10)
        self.assertEqual(cache.resolve(make_query(2, b"a.lab.test"))[3] & 0xF,
                         0)
        # The retained step history is untouched by a confirmation.
        before = list(self.zone._history)
        self.primary.script([ixfr_frame(self.txid(3), [soa(10, expire=50)])])
        self.zone.refresh_incremental()
        self.assertEqual(self.zone._history, before)


if __name__ == "__main__":
    unittest.main()
