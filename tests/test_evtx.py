import os
import shutil
import tempfile
import unittest
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

from evtxwriter import Ev, Raw, name_hash, write_evtx

from evtxhunter.evtx import FileInfo, ParseError, _filetime_str, read_events
from evtxhunter.hunter import missing_ranges

T0 = datetime(2026, 10, 30, 21, 10, 5, 123456, tzinfo=timezone.utc)

# REAL64 (0x0C), REAL32 (0x0B) and SYSTEMTIME (0x12) values with the text wevtutil printed for each (Windows 11,
# 2026-12-22): the first five REAL64 and the first SYSTEMTIME are values seen in real logs of that machine
_D = lambda x: Raw(0x0C, struct.pack("<d", x))                                     # noqa: E731
_F = lambda x: Raw(0x0B, struct.pack("<f", x))                                     # noqa: E731
_Q = lambda bits: Raw(0x0C, struct.pack("<Q", bits))                               # noqa: E731
_ST = lambda *f: Raw(0x12, struct.pack("<8H", *f))                                 # noqa: E731
WINDOWS_RENDERS = {
    "d0": (_D(0.0), "0"), "d1": (_D(4.0), "4"), "d2": (_D(328.0), "328"),
    "d3": (_D(0.01600000075995922), "0.0160000007599592"), "d4": (_D(0.06300000101327896), "0.063000001013279"),
    "d5": (_D(-0.0), "-0"), "d6": (_D(1 / 3), "0.333333333333333"), "d7": (_D(1e15), "1e+015"),
    "d8": (_D(123456789012345678.0), "1.23456789012346e+017"), "d9": (_D(2.5e-7), "2.5e-007"),
    "d10": (_D(5e-324), "4.94065645841247e-324"), "d11": (_D(1.7976931348623157e308), "1.79769313486232e+308"),
    "d12": (_D(100000000000000.5), "100000000000000"), "d13": (_D(float("inf")), "1.#INF"),
    "d14": (_D(float("-inf")), "-1.#INF"), "d15": (_Q(0x7FF8000000000000), "1.#QNAN"),
    "d16": (_Q(0xFFF8000000000000), "-1.#IND"), "d17": (_Q(0x7FF0000000000001), "1.#SNAN"),
    "d18": (_Q(0xFFF0000000000001), "-1.#SNAN"), "d19": (_Q(0x7FF8000000000123), "1.#QNAN"),
    "f0": (_F(0.1), "0.1"), "f1": (_F(16777217.0), "1.677722e+007"), "f2": (_F(3.4e38), "3.4e+038"),
    "f3": (_F(0.016), "0.016"), "f4": (Raw(0x0B, struct.pack("<I", 1)), "1.401298e-045"),
    "f5": (Raw(0x0B, struct.pack("<I", 0x7F800001)), "1.#QNAN"), "f6": (Raw(0x0B, struct.pack("<I", 0xFFC00000)), "-1.#IND"),
    "f7": (Raw(0x0B, struct.pack("<I", 0xFF800001)), "-1.#QNAN"), "f8": (_F(float("-inf")), "-1.#INF"),
    "s0": (_ST(2026, 11, 0, 8, 0, 5, 25, 940), "2026-11-08T00:05:25.9400000Z"),
    "s1": (_ST(2026, 1, 9, 1, 0, 0, 0, 999), "2026-01-01T00:00:00.9990000Z"),
    "s2": (_ST(2000, 2, 0, 29, 0, 0, 0, 0), "2000-02-29T00:00:00.0000000Z"),
}


class TempDir(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, events, name="t.evtx"):
        path = self.dir / name
        write_evtx(path, events)
        return path


class ReaderTest(TempDir):
    def test_round_trip_of_system_and_event_data(self):
        path = self.write([Ev(41, T0, 4625, user_sid="S-1-5-21-1004336348-1177238915-682003330-512",
                              data={"TargetUserName": "admin", "IpAddress": "203.0.113.50", "LogonType": "10"})])
        info = FileInfo(str(path))
        [e] = list(read_events(str(path), info))
        self.assertEqual((e.record_id, e.event_id, e.channel, e.computer), (41, 4625, "Security", "WS01.corp.example"))
        self.assertEqual(e.provider, "Microsoft-Windows-Security-Auditing")
        self.assertEqual(e.time, T0)
        self.assertEqual(e.user_sid, "S-1-5-21-1004336348-1177238915-682003330-512")
        self.assertEqual(e.data, {"TargetUserName": "admin", "IpAddress": "203.0.113.50", "LogonType": "10"})
        self.assertEqual((info.records, info.errors, info.bad_checksums), (1, 0, []))

    def test_templates_are_reused_across_records_and_chunks(self):
        events = [Ev(i, T0 + timedelta(seconds=i), 4625, data={"TargetUserName": f"user{i}", "LogonType": "3"})
                  for i in range(1, 2001)]
        path = self.write(events)
        info = FileInfo(str(path))
        got = list(read_events(str(path), info))
        self.assertEqual(len(got), 2000)
        self.assertGreater(info.chunks, 1)                       # forced across several 64 KiB chunks
        self.assertEqual(got[1999].data["TargetUserName"], "user2000")
        self.assertEqual(info.errors, 0)

    def test_value_types(self):
        path = self.write([Ev(1, T0, 7045, provider="Service Control Manager", channel="System",
                              data={"Unicode": "خدمة ✓ ünïcode", "Count": 42, "List": ["a", "", "c"]})])
        [e] = list(read_events(str(path)))
        self.assertEqual(e.data["Unicode"], "خدمة ✓ ünïcode")
        self.assertEqual(e.data["Count"], "42")
        # arrays become repeated keys, empty items kept, as Windows renders <Data> per item
        self.assertEqual((e.data["List"], e.data["List_2"], e.data["List_3"]), ("a", "", "c"))
        self.assertIsNone(e.user_sid)                            # optional substitution left null

    def test_corruption_is_detected_not_fatal(self):
        path = self.write([Ev(i, T0, 4624, data={"TargetUserName": "u"}) for i in range(1, 50)])
        raw = bytearray(path.read_bytes())
        raw[0x1000 + 0x400] ^= 0xFF                              # flip a byte inside chunk 0's records
        path.write_bytes(bytes(raw))
        info = FileInfo(str(path))
        list(read_events(str(path), info))
        self.assertIn("chunk 0 records", info.bad_checksums)

    def test_truncated_file(self):
        path = self.write([Ev(i, T0, 4624, data={"TargetUserName": "u" * 40}) for i in range(1, 400)])
        raw = path.read_bytes()
        path.write_bytes(raw[:0x1000 + 0x10000 + 3000])           # second chunk cut short
        info = FileInfo(str(path))
        events = list(read_events(str(path), info))
        self.assertTrue(events)

    def test_not_an_evtx_file(self):
        path = self.dir / "x.evtx"
        path.write_bytes(b"MZ" + bytes(5000))
        with self.assertRaises(ParseError):
            list(read_events(str(path)))

    def test_filetime_rendering_matches_windows(self):
        self.assertEqual(_filetime_str(0), "1601-01-01T00:00:00.0000000Z")
        # 1 Jan 2020 = 116444736000000000 (Unix epoch) + 1577836800 s * 10^7
        self.assertEqual(_filetime_str(132_223_104_001_234_567), "2020-01-01T00:00:00.1234567Z")

    def test_real_and_systemtime_rendering_matches_windows(self):
        # synthetic values; the expected text is what wevtutil printed for the same bytes
        path = self.write([Ev(1, T0, 1, provider="P", channel="Application",
                              data={k: v for k, (v, _) in WINDOWS_RENDERS.items()})])
        [e] = list(read_events(str(path)))
        self.assertEqual({k: e.data[k] for k in WINDOWS_RENDERS}, {k: t for k, (_, t) in WINDOWS_RENDERS.items()})

    def test_name_hash_matches_a_real_log(self):
        self.assertEqual(name_hash("Event"), 0x0CBA)              # stored hash read from a real System.evtx

    def test_missing_ranges(self):
        self.assertEqual(missing_ranges([5, 1, 2, 3, 9, 10]), [(4, 4), (6, 8)])
        self.assertEqual(missing_ranges([7, 8, 9]), [])


@unittest.skipUnless(shutil.which("wevtutil") and os.name == "nt", "needs Windows' own decoder")
class AgainstWindowsTest(TempDir):
    """Our writer's files must open in Windows, and our reader must agree with Windows on every field."""

    def test_windows_decodes_our_files_exactly_like_we_do(self):
        from wevtutil_diff import compare
        events = [Ev(i, T0 + timedelta(seconds=i), 4625 if i % 3 else 4624,
                     user_sid="S-1-5-18" if i % 2 else None,
                     data={"TargetUserName": f"user{i % 7}", "IpAddress": "203.0.113.50", "LogonType": "10",
                           "Status": "0xc000006d", "Note": "مرحبا" if i % 5 == 0 else "plain"})
                  for i in range(1, 1201)]
        path = self.write(events)
        result = compare(str(path))
        self.assertEqual(result["reference"], 1200)
        self.assertEqual(sum(result["mismatches"].values()), 0, result["examples"])

    def test_windows_renders_reals_and_systemtimes_like_we_do(self):
        from wevtutil_diff import compare
        path = self.write([Ev(1, T0, 1, provider="P", channel="Application",
                              data={k: v for k, (v, _) in WINDOWS_RENDERS.items()})])
        result = compare(str(path))
        self.assertEqual(result["reference"], 1)
        self.assertEqual(sum(result["mismatches"].values()), 0, result["examples"])

    @unittest.skipUnless(os.environ.get("CI") or os.environ.get("EVTXHUNTER_DIFF"), "slow: set EVTXHUNTER_DIFF=1")
    def test_real_system_log_matches_windows(self):
        import subprocess
        from wevtutil_diff import compare
        path = self.dir / "System.evtx"
        subprocess.run(["wevtutil", "epl", "System", str(path)], check=True)
        result = compare(str(path))
        self.assertGreater(result["compared"], 0)
        self.assertEqual(sum(result["mismatches"].values()), 0, result["examples"])


if __name__ == "__main__":
    unittest.main()
