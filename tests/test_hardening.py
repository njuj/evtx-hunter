"""Hostile logs, hostile rules, hostile field values, and the benign look-alikes added in 0.3.0.

Every log here is synthetic and built in memory: Binary XML written by hand, record ids and times made
up, addresses from the documentation ranges. Checks that hung before 0.3.0 run in a child process with a
timeout, so on an old version they fail instead of stalling the suite."""

import csv
import json
import os
import random
import re
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from evtxhunter import sigma  # noqa: E402
from evtxhunter.correlate import FIELDS, Correlator  # noqa: E402
from evtxhunter.evtx import Event, FileInfo, read_events  # noqa: E402
from evtxhunter.hunter import hunt  # noqa: E402
from evtxhunter.rules import load_builtin  # noqa: E402
from evtxwriter import Ev, write_evtx  # noqa: E402

ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}
T0 = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
FRAG = 0x200 + 0x18                           # chunk offset of the first record's Binary XML


# hand-written Binary XML

def _name(text):
    return struct.pack("<IHH", 0, 0, len(text)) + text.encode("utf-16-le") + b"\0\0"


def _open(at, name=None, name_off=0, empty=False):
    """An element at chunk offset `at`, its name inline (name) or by reference (name_off)."""
    head = b"\x01" + struct.pack("<HII", 0xFFFF, 0, at + 11 if name else name_off)
    return head + (_name(name) if name else b"") + (b"\x03" if empty else b"\x02")


def _sub(index, vtype):
    return b"\x0d" + struct.pack("<HB", index, vtype)


def _values(specs):
    return (struct.pack("<I", len(specs)) + b"".join(struct.pack("<HBB", len(raw), t, 0) for t, raw in specs)
            + b"".join(raw for _, raw in specs))


def _instance(at, template_off=None, body=None):
    """Template instance at chunk offset `at`: the definition inline (body) or a reference."""
    head = b"\x0c\x01" + struct.pack("<II", 0x1234, at + 10 if body is not None else template_off)
    return head if body is None else head + struct.pack("<I", 0) + bytes(16) + struct.pack("<I", len(body)) + body


def _record(fragment, rid=1):
    body = struct.pack("<QQ", rid, 132000000000000000) + fragment
    size = 12 + len(body)
    size += -size % 8
    return b"\x2a\x2a\x00\x00" + struct.pack("<I", size) + body + bytes(size - 12 - len(body)) + struct.pack("<I", size)


def _chunk(records):
    buf = bytearray(0x200) + bytearray(records)
    used = len(buf)
    buf += bytes(0x10000 - used)
    buf[0:8] = b"ElfChnk\x00"
    struct.pack_into("<QQQQ", buf, 8, 1, 1, 1, 1)
    struct.pack_into("<III", buf, 0x28, 128, 0x200, used)
    struct.pack_into("<I", buf, 0x34, zlib.crc32(bytes(buf[0x200:used])) & 0xFFFFFFFF)
    struct.pack_into("<I", buf, 0x7C, zlib.crc32(bytes(buf[:0x78] + buf[0x80:0x200])) & 0xFFFFFFFF)
    return bytes(buf)


def _file(path, chunks):
    h = bytearray(0x1000)
    h[0:8] = b"ElfFile\x00"
    struct.pack_into("<QQQIHHHH", h, 8, 0, len(chunks) - 1, 1, 128, 2, 3, 0x1000, len(chunks))
    struct.pack_into("<I", h, 0x7C, zlib.crc32(bytes(h[:0x78])) & 0xFFFFFFFF)
    Path(path).write_bytes(bytes(h) + b"".join(chunks))


def deep_elements(depth=4000):
    frag = bytearray(b"\x0f\x01\x01\x00") + _open(FRAG + 4, "a")
    for _ in range(depth - 1):
        frag += _open(FRAG + len(frag), name_off=FRAG + 4 + 11)
    return [_chunk(_record(bytes(frag) + b"\x04" * depth + b"\x00"))]


def nested_binxml(levels=2500):
    body = b"\x0f\x01\x01\x00" + _sub(0, 0x21) + b"\x00"
    frag = bytearray(b"\x0f\x01\x01\x00") + _instance(FRAG + 4, body=body)
    inner = b""
    for _ in range(levels):
        level = b"\x0f\x01\x01\x00" + _instance(0, FRAG + 14) + _values([(0x21, inner)] if inner else [(0, b"")])
        if len(level) > 60000:
            break
        inner = level
    return [_chunk(_record(bytes(frag) + _values([(0x21, inner)])))]


def amplified(refs=4000, depth=3):
    """One template naming value 0 `refs` times; value 0 is BinXML using that same template: refs**depth."""
    body = b"\x0f\x01\x01\x00" + _sub(0, 0x21) * refs + b"\x00"
    frag = bytearray(b"\x0f\x01\x01\x00") + _instance(FRAG + 4, body=body)
    inner = b"\x0f\x01\x01\x00" + _instance(0, FRAG + 14) + _values([(0, b"")])
    for _ in range(depth - 1):
        inner = b"\x0f\x01\x01\x00" + _instance(0, FRAG + 14) + _values([(0x21, inner)])
    return [_chunk(_record(bytes(frag) + _values([(0x21, inner)])))]


def _template_record(elements, value):
    """<elements...>{sub 0}</...> with one value; elements are names, outermost first."""
    body_at = FRAG + 4 + 10 + 24
    body = bytearray(b"\x0f\x01\x01\x00")
    for name in elements:
        body += _open(body_at + len(body), name)
    body += _sub(0, value[0]) + b"\x04" * len(elements) + b"\x00"
    frag = b"\x0f\x01\x01\x00" + _instance(FRAG + 4, body=bytes(body))
    return frag, FRAG + len(frag)


def xml_element_as_text():
    """<System><Computer>{BinXML <a><b/></a>}</Computer></System>: an element inside text."""
    frag, values_at = _template_record(["System", "Computer"], (0x21, b""))
    val_at = values_at + 8
    v = bytearray(b"\x0f\x01\x01\x00") + _open(val_at + 4, "a")
    v += _open(val_at + len(v), "b", empty=True) + b"\x04\x00"
    return [_chunk(_record(frag + _values([(0x21, bytes(v))])))]


def repeated_keys(n=30000):
    frag, _ = _template_record(["EventData", "Data"], (0x81, b""))
    return [_chunk(_record(frag + _values([(0x81, b"\x00\x00" * n)])))]


def template_reuse(chunks=1, subs=7000):
    """Hundreds of tiny records each reusing one huge template."""
    out = []
    for _ in range(chunks):
        body = b"\x0f\x01\x01\x00" + _open(FRAG + 4 + 10 + 24 + 4, "EventData") + _sub(0, 1) * subs + b"\x04\x00"
        recs = bytearray(_record(b"\x0f\x01\x01\x00" + _instance(FRAG + 4, body=body) + _values([(1, b"x\x00")])))
        small = _record(b"\x0f\x01\x01\x00" + _instance(0, FRAG + 14) + _values([(1, b"x\x00")]))
        while 0x200 + len(recs) + len(small) <= 0x10000:
            recs += small
        out.append(_chunk(bytes(recs)))
    return out


def fresh_templates():
    """Fake records hidden in a record's slack, each naming a template at a new offset of a stream of
    substitution tokens, so each one parses a new template of ~1,000 nodes."""
    frag = b"\x0f\x01\x01\x00" + _open(FRAG + 4, "a", empty=True) + b"\x00"
    head = 0x18 + len(frag)
    fakes = bytearray(-(0x200 + head) % 8)
    target, stream_at = 0x8000, 0x8000
    while 0x200 + head + len(fakes) + 0x28 < stream_at:
        f = b"\x2a\x2a\x00\x00" + struct.pack("<IQQ", 0x28, 9, 0) + b"\x0f\x01\x01\x00\x0c\x01"
        fakes += f + struct.pack("<II", 0, target) + bytes(0x28 - len(f) - 8)
        target += 4
    body = frag + bytes(fakes)
    size = 0x18 + len(body) + 4
    size += -size % 8
    rec = b"\x2a\x2a\x00\x00" + struct.pack("<IQQ", size, 1, 132000000000000000) + body
    rec += bytes(size - 4 - len(rec)) + struct.pack("<I", size)
    stream = b"\x0d\x10\x00\x00" * ((0x10000 - stream_at - 64) // 4)
    return [_chunk(rec + bytes(stream_at - 0x200 - len(rec)) + stream)]


CHILD = textwrap.dedent("""
    import json, sys
    sys.path.insert(0, sys.argv[1])
    from evtxhunter.evtx import FileInfo, read_events
    info = FileInfo(sys.argv[2])
    events = list(read_events(sys.argv[2], info))
    print(json.dumps({"events": len(events), "errors": info.errors, "data": len(events[0].data) if events else 0,
                      "incomplete": getattr(info, "incomplete", None), "bad": info.bad_checksums}))
""")


class TempDir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def read_in_child(self, chunks, timeout=60):
        """Read a crafted log in a child process: (result dict, seconds). Fails, never hangs, on a hang."""
        path = self.dir / "crafted.evtx"
        _file(path, chunks)
        start = time.perf_counter()
        try:
            p = subprocess.run([sys.executable, "-c", CHILD, str(ROOT), str(path)], capture_output=True, text=True,
                               timeout=timeout, env=ENV)
        except subprocess.TimeoutExpired:
            self.fail(f"reading the crafted log took over {timeout} s")
        self.assertEqual(p.returncode, 0, p.stderr[-600:])
        return json.loads(p.stdout), time.perf_counter() - start


class HostileLogs(TempDir):
    def test_deep_nesting_is_an_unreadable_record_not_a_crash(self):
        for build in (deep_elements, nested_binxml):
            with self.subTest(build.__name__):
                result, _ = self.read_in_child(build())
                self.assertEqual((result["events"], result["errors"]), (0, 1))

    def test_one_value_named_thousands_of_times_is_expanded_once(self):
        result, seconds = self.read_in_child(amplified(), timeout=60)      # 4000**3 expansions before
        self.assertEqual((result["events"], result["errors"]), (1, 0))
        self.assertLess(seconds, 30)

    def test_an_element_inside_embedded_text_is_read(self):
        result, _ = self.read_in_child(xml_element_as_text())              # TypeError crashed the run
        self.assertEqual((result["events"], result["errors"]), (1, 0))

    def test_thousands_of_repeated_names_stay_linear(self):
        result, seconds = self.read_in_child(repeated_keys(), timeout=60)  # quadratic: over 15 minutes
        self.assertEqual(result["data"], 30000)
        self.assertLess(seconds, 30)

    def test_a_chunk_that_costs_too_much_is_cut_and_reported(self):
        for build in (template_reuse, fresh_templates):
            with self.subTest(build.__name__):
                result, seconds = self.read_in_child(build(), timeout=60)
                self.assertEqual(result["incomplete"], ["chunk 0: work limit reached, the rest of the chunk was not read"])
                self.assertLess(seconds, 30)

    def test_incomplete_analysis_is_a_finding_and_not_intact(self):
        path = self.dir / "Security.evtx"
        _file(path, template_reuse())
        findings, stats = hunt([path], load_builtin())
        self.assertFalse(stats[0].intact)
        self.assertIn("analysis-incomplete", [f.rule_id for f in findings])

    def test_real_logs_stay_well_inside_the_work_limits(self):
        for log in sorted((ROOT / "examples" / "demo").glob("*.evtx")):
            info = FileInfo(str(log))
            list(read_events(str(log), info))
            self.assertEqual((info.incomplete, info.errors), ([], 0), log.name)


class RecordWalk(TempDir):
    def setUp(self):
        super().setUp()
        events = [Ev(i, T0 + timedelta(seconds=i), 1102 if i == 5 else 4688,
                     data={"CommandLine": f"cmd /c echo {i}", "SubjectUserName": "u"}) for i in range(1, 11)]
        write_evtx(self.dir / "base.evtx", events)
        self.raw = bytearray((self.dir / "base.evtx").read_bytes())
        self.records = [m for m in range(0x1200, 0x11000, 8) if self.raw[m:m + 4] == b"\x2a\x2a\x00\x00"]

    def forge(self, edit):
        """Edit chunk 0, then recompute both checksums the way a careful tamperer would."""
        b = bytearray(self.raw)
        edit(b)
        c = 0x1000
        free = struct.unpack_from("<I", b, c + 0x30)[0]
        if 0x200 <= free <= 0x10000:
            struct.pack_into("<I", b, c + 0x34, zlib.crc32(bytes(b[c + 0x200:c + free])) & 0xFFFFFFFF)
        struct.pack_into("<I", b, c + 0x7C, zlib.crc32(bytes(b[c:c + 0x78] + b[c + 0x80:c + 0x200])) & 0xFFFFFFFF)
        path = self.dir / "forged.evtx"
        path.write_bytes(bytes(b))
        findings, stats = hunt([path], load_builtin())
        return {f.rule_id for f in findings}, stats[0]

    def test_a_damaged_record_header_does_not_hide_the_rest_of_the_chunk(self):
        def bad_magic(b):
            b[self.records[2]:self.records[2] + 4] = b"XXXX"

        def bad_size(b):
            struct.pack_into("<I", b, self.records[2] + 4, 0xFFFFFF00)

        def unaligned_size(b):                                           # the walk lands between two records
            size = struct.unpack_from("<I", b, self.records[2] + 4)[0]
            struct.pack_into("<I", b, self.records[2] + 4, size + 4)
        for edit, lost in ((bad_magic, 3), (bad_size, 3), (unaligned_size, 4)):
            with self.subTest(edit.__name__):
                rules, st = self.forge(edit)                            # before: 2 or 3 events, log "intact"
                self.assertEqual((st.events, st.errors, st.missing), (9, 1, [(lost, lost)]))
                self.assertFalse(st.intact)
                self.assertIn("security-log-cleared", rules)

    def test_a_forged_free_space_offset_is_reported(self):
        def forged_free(b):
            b[self.records[6] + 0x40] ^= 0xFF                            # an edit the records checksum would show
            struct.pack_into("<I", b, 0x1000 + 0x30, 0xFFFFFFFF)         # ... but with free out of range it was skipped
        rules, st = self.forge(forged_free)
        self.assertEqual(st.bad_checksums, ["chunk 0 free-space offset"])
        self.assertIn("checksum-mismatch", rules)

    def test_a_chunk_header_that_does_not_count_its_records_is_reported(self):
        # before, each of these read as an intact log: no checksum, gap or unreadable record showed the edit
        def wiped_newest(b):                                             # the newest records zeroed, checksums redone
            b[self.records[3]:self.records[-1] + 0x400] = bytes(self.records[-1] + 0x400 - self.records[3])

        def numbers_reversed(b):
            struct.pack_into("<QQ", b, 0x1000 + 8, 10, 1)

        def last_record_moved(b):
            struct.pack_into("<I", b, 0x1000 + 0x2C, self.records[4] - 0x1000)
        for edit, events, problems in ((wiped_newest, 3, ["chunk 0 record count", "chunk 0 last-record offset"]),
                                       (numbers_reversed, 10, ["chunk 0 record count"]),
                                       (last_record_moved, 10, ["chunk 0 last-record offset"])):
            with self.subTest(edit.__name__):
                rules, st = self.forge(edit)
                self.assertEqual(st.events, events)
                self.assertEqual(st.bad_checksums, problems)
                self.assertFalse(st.intact)
                self.assertIn("checksum-mismatch", rules)

    def test_a_chunk_without_its_signature_is_reported(self):
        # before, a listed chunk whose signature was damaged was skipped as unused: 0 events, "intact"
        b = bytearray(self.raw)
        b[0x1000:0x1008] = b"ElfChnX\0"
        path = self.dir / "sig.evtx"
        path.write_bytes(bytes(b))
        _, stats = hunt([path], load_builtin())
        self.assertEqual((stats[0].events, stats[0].bad_checksums), (0, ["chunk 0 signature"]))
        self.assertFalse(stats[0].intact)

    def test_a_record_whose_template_is_empty_is_unreadable(self):
        # before, a template offset pointing at the chunk header gave an "event" with no fields, counted as read
        def template_at_chunk_start(b):
            struct.pack_into("<I", b, self.records[1] + 0x18 + 4 + 6, 0)
        _, st = self.forge(template_at_chunk_start)
        self.assertEqual((st.events, st.errors), (9, 1))

    def test_zero_fill_after_the_last_record_is_not_an_error(self):
        def stale_free(b):                                               # a log copied while in use
            free = struct.unpack_from("<I", b, 0x1000 + 0x30)[0]
            struct.pack_into("<I", b, 0x1000 + 0x30, free + 0x400)
        _, st = self.forge(stale_free)
        self.assertEqual((st.events, st.errors, st.bad_checksums), (10, 0, []))


SIGMA_HEAD = "title: t\nid: 00000000-0000-0000-0000-000000000001\nlogsource:\n    category: process_creation\n    product: windows\n"


def sigma_event(command_line):
    return Event(1, 1, "", "Microsoft-Windows-Sysmon/Operational", "", T0, data={"CommandLine": command_line})


class HostileSigmaRules(TempDir):
    def load(self, text):
        path = self.dir / "rule.yml"
        path.write_text(text, encoding="utf-8")
        return sigma.load(path)

    def test_deep_yaml_and_conditions_are_skipped_not_fatal(self):
        deep = "title: t\ndetection:\n" + "".join("  " * (i + 1) + f"k{i}:\n" for i in range(1500)) + "  condition: k0\n"
        self.assertEqual(self.load(deep).skipped, {"nested too deeply": 1})
        for cond in ("not " * 3000 + "sel", "(" * 3000 + "sel" + ")" * 3000):
            loaded = self.load(SIGMA_HEAD + f"detection:\n    sel:\n        Image: x\n    condition: {cond}\n")
            self.assertEqual(loaded.skipped, {"condition nested too deeply": 1})

    def test_a_long_and_chain_is_matched_without_overflowing_the_stack(self):
        loaded = self.load(SIGMA_HEAD + "detection:\n    sel:\n        CommandLine|contains: x\n    condition: "
                           + " and ".join(["sel"] * 3000) + "\n")
        self.assertTrue(loaded.rules[0].matches(sigma_event("x")))     # RecursionError while hunting before

    def test_wildcards_cost_linear_time_on_a_maximal_command_line(self):
        code = textwrap.dedent(f"""
            import sys
            sys.path.insert(0, {str(ROOT)!r})
            from evtxhunter import sigma
            from evtxhunter.evtx import Event
            head = {SIGMA_HEAD!r}
            for pattern, text in (("*a*b*", "a" * 32000), ("*a*a*b*", "a" * 32000), ("*\\\\\\\\*\\\\\\\\*.exe", "\\\\" * 32000)):
                rule = sigma.SigmaRule(sigma.load_yaml(head + "detection:\\n    sel:\\n        CommandLine|contains: '"
                                                       + pattern + "'\\n    condition: sel\\n"), "x")
                e = Event(1, 1, "", "Microsoft-Windows-Sysmon/Operational", "", None, data={{"CommandLine": text}})
                assert not rule.matches(e)
        """)
        try:
            p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30, env=ENV)
        except subprocess.TimeoutExpired:
            self.fail("a wildcard value took over 30 s on 32,000 characters (it backtracked for minutes)")
        self.assertEqual(p.returncode, 0, p.stderr[-600:])

    def test_piecewise_wildcards_match_exactly_what_the_regex_matched(self):
        rng = random.Random(7)
        for _ in range(4000):
            value = "".join(rng.choice("ab*?-") for _ in range(rng.randint(1, 6)))
            text = "".join(rng.choice("ab-/\n") for _ in range(rng.randint(1, 10)))
            for mode in ("contains", "startswith", "endswith", None):
                for windash in (False, True):
                    mods = [m for m in (mode, "windash" if windash else None) if m]
                    pieces = sigma._glob_pieces(value)
                    if windash:
                        pieces = [x.replace("\\-", "-").replace("-", "[-/\u2013\u2014\u2015]") for x in pieces]
                    body = ".*".join(pieces)
                    rx = {"contains": f"(?:{body})", "startswith": f"^(?:{body})",
                          "endswith": f"(?:{body})$"}.get(mode, f"^(?:{body})$")
                    want = re.search(rx, text, re.S | re.I) is not None
                    got = bool(sigma._compile_values(mods, [value])(text, lambda n: None))
                    self.assertEqual(got, want, (value, text, mods))


class BuiltinRules(unittest.TestCase):
    def test_rewritten_regexes_are_linear_and_still_match(self):
        rules = {r.id: r for r in load_builtin()}
        sysmon = "Microsoft-Windows-Sysmon/Operational"
        hostile = [("ps-classic-encoded-host", 400, "Windows PowerShell",
                    {"Data": "HostApplication=powershell" + "x" * 16000 + " " * 16000}),        # 15.6 s before
                   ("ps-classic-encoded-host", 400, "Windows PowerShell", {"Data": "hostapplication=" + "powershell" * 3200}),
                   ("lsass-memory-dump", 1, sysmon, {"CommandLine": "procdump " * 3600})]           # 2.4 s before
        for rid, eid, channel, data in hostile:
            start = time.perf_counter()
            self.assertFalse(rules[rid].matches(Event(1, eid, "", channel, "", T0, data=data)))
            self.assertLess(time.perf_counter() - start, 5, rid)
        positive = [("ps-classic-encoded-host", 400, "Windows PowerShell",
                     {"Data": "HostApplication=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -nop -enc "
                              "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"}),
                    ("lsass-memory-dump", 1, sysmon, {"CommandLine": "procdump64.exe -accepteula -ma lsass.exe out.dmp"}),
                    ("lsass-memory-dump", 1, sysmon, {"CommandLine": "x procdumpx then procdump -ma LSASS.exe"})]
        for rid, eid, channel, data in positive:
            self.assertTrue(rules[rid].matches(Event(1, eid, "", channel, "", T0, data=data)), data)

    def test_encoded_host_pattern_matches_as_before(self):
        # the rewrite only makes the first part atomic (no retry of a later "powershell" in the same token): on a
        # seeded corpus it must match the same strings, with the same spans, as the phase-4 pattern
        old = re.compile(r"""hostapplication=\S*?(powershell|pwsh).*?\s[-/](e|ec|enc|enco|encod|encode|encoded|"""
                         r"""encodedc|encodedcommand)\s+['\"]?[a-z0-9+/]{16}""")
        new = {r.id: r for r in load_builtin()}["ps-classic-encoded-host"].where[0].values[0]
        parts = ["hostapplication=", "HostApplication=", "powershell", "pwsh", "PowerShell.exe", "pwsh.exe", " ", "\t",
                 "\n", "  ", "-", "/", "e", "ec", "enc", "encodedcommand", "-e", "/enc", "-EncodedCommand", "'", '"',
                 "SQBFAFgAIAAoAE4A", "aaaaaaaaaaaaaaaa", "x", "C:\\Windows\\", "-nop", "=", "+/"]
        rng = random.Random(20261223)
        texts = ["".join(rng.choice(parts) for _ in range(rng.randint(1, 30))).lower() for _ in range(3000)]
        for _ in range(3000):          # near-matches: a command line with one or two parts dropped, doubled or swapped
            line = ["hostapplication=", rng.choice(["c:\\x\\", "", "pwsh"]), rng.choice(["powershell", "pwsh", "power"]),
                    rng.choice([".exe", "", "powershell"]), rng.choice([" ", "\t", "", "\n"]), rng.choice(["-nop ", ""]),
                    rng.choice(["-", "/", ""]), rng.choice(["e", "enc", "encodedcommand", "en", "encodedcommandx"]),
                    rng.choice([" ", "  ", "", "\t"]), rng.choice(["'", '"', ""]),
                    rng.choice(["sqbfafgaiaaoae4a", "aaaaaaaaaaaaaaa", "+/+/+/+/+/+/+/+/x", "a" * 40])]
            for _ in range(rng.randint(0, 2)):
                i, j = rng.randrange(len(line)), rng.randrange(len(line))
                line[i], line[j] = rng.choice([(line[j], line[i]), (line[i] * 2, line[j]), ("", line[j])])
            texts.append("".join(line))
        texts += ["hostapplication=powershell" + "x" * 16000 + " " * 16000, "hostapplication=" + "powershell" * 3200,
                  "hostapplication=c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe -nop -enc "
                  "sqbfafgaiaaoae4azqb3ac0atwbiagoazqbjahqa", "procdump " * 3600,
                  "procdump64.exe -accepteula -ma lsass.exe out.dmp", "x procdumpx then procdump -ma lsass.exe"]
        spans = [(m is not None, m and m.span()) for m in map(old.search, texts)]
        differ = [(t[:80], a, b) for t, a, b in zip(texts, spans, (new.search(t) for t in texts))
                  if a != (b is not None, b and b.span())]
        self.assertEqual(differ[:3], [])
        self.assertEqual(len(texts), 6006)
        self.assertGreater(sum(found for found, _ in spans), 100)     # the corpus holds matches, not only misses

    def test_windows_own_rundll32_tasks_are_not_high(self):
        tasks = [r for r in load_builtin() if r.id.startswith("scheduled-task")]

        def task(command, args):
            content = f"<Actions><Exec><Command>{command}</Command><Arguments>{args}</Arguments></Exec></Actions>"
            e = Event(1, 4698, "", "Security", "", T0, data={"TaskContent": content, "TaskName": "\\t"})
            return [r.id for r in tasks if r.matches(e)]
        system32 = "%windir%\\system32\\rundll32.exe"
        self.assertEqual(task(system32, "%windir%\\system32\\PcaSvc.dll,PcaPatchSdbTask"), ["scheduled-task-created"])
        self.assertEqual(task(system32, "/d acproxy.dll,PerformAutochkOperations"), ["scheduled-task-created"])
        for command, args in (("rundll32.exe", 'javascript:"\\..\\mshtml,RunHTMLApplication"'),
                              (system32, "C:\\Users\\Public\\x.dll,Start"),
                              ("rundll32.exe", "\\\\203.0.113.5\\s\\x.dll,Start"),
                              (system32, "PcaSvc.dll,X</Arguments></Exec><Exec><Command>powershell.exe")):
            self.assertEqual(task(command, args), ["scheduled-task-suspicious"], args)


class Correlation(unittest.TestCase):
    def test_success_lookup_is_indexed(self):
        code = textwrap.dedent(f"""
            import sys
            from datetime import datetime, timedelta, timezone
            sys.path.insert(0, {str(ROOT)!r})
            from evtxhunter.correlate import Correlator
            from evtxhunter.evtx import Event
            t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
            c = Correlator()
            for i in range(20000):
                c.feed(Event(i, 4625, "", "Security", "WS", t0 + timedelta(seconds=i),
                             data={{"TargetUserName": f"u{{i // 10}}", "IpAddress": "198.51.100.7"}}), "s")
            for i in range(100000):
                c.feed(Event(10**7 + i, 4624, "", "Security", "WS", t0 + timedelta(seconds=i % 600),
                             data={{"TargetUserName": f"x{{i}}", "IpAddress": "198.51.100.8"}}), "s")
            assert len(c.run()) == 2001
        """)
        try:                                                            # 55 s before
            p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30, env=ENV)
        except subprocess.TimeoutExpired:
            self.fail("2,000 bursts over 100,000 logons took over 30 s")
        self.assertEqual(p.returncode, 0, p.stderr[-600:])

    def test_only_the_fields_correlations_read_are_kept(self):
        c = Correlator()
        data = {k: "x" for k in ("SubjectUserSid", "LogonGuid", "ProcessName", "TargetUserName", "IpAddress")}
        c.feed(Event(1, 4624, "", "Security", "WS", T0, data=data), "s")
        self.assertEqual(set(c.events[4624][0][0].data), {"TargetUserName", "IpAddress"})
        self.assertLessEqual(set(c.events[4624][0][0].data), set(FIELDS))

    def test_brute_force_lists_every_record_as_evidence(self):
        c = Correlator()
        for i in range(12):
            c.feed(Event(100 + i, 4625, "", "Security", "WS", T0 + timedelta(seconds=i),
                         data={"TargetUserName": "admin", "IpAddress": "198.51.100.7"}), "s")
        brute = next(f for f in c.run() if f.rule_id == "brute-force")
        self.assertEqual(brute.record_ids, list(range(100, 112)))


class Output(TempDir):
    def setUp(self):
        super().setUp()
        esc, rlo = "\x1b", "\u202e"
        events = [Ev(1, T0, 4688, computer='=HYPERLINK("http://example.com","x")',
                     data={"NewProcessName": "C:\\Windows\\System32\\certutil.exe",
                           "CommandLine": f"certutil -urlcache -f http://example.com/a {esc}]0;x{esc}\\{esc}[2J{rlo}txt.exe",
                           "SubjectUserName": "bob"})]
        events += [Ev(10 + i, T0 + timedelta(seconds=i), 4625,
                      data={"TargetUserName": "admin\n  2026-01-01 12:00:00  X CRITICAL forged line",
                            "IpAddress": "198.51.100.7", "LogonType": "3"}) for i in range(12)]
        write_evtx(self.dir / "Security.evtx", events)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "evtxhunter", str(self.dir / "Security.evtx"), "--no-color", *args],
                              cwd=ROOT, capture_output=True, text=True, encoding="utf-8", env=ENV)

    def test_terminal_report_escapes_event_fields(self):
        out = self.cli().stdout
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)
        self.assertIn("\\x1b]0;x", out)
        self.assertIn("\\u202etxt.exe", out)
        self.assertFalse(any(line.lstrip().startswith("2026-01-01 12:00:00  X CRITICAL forged") for line in out.splitlines()))
        self.assertIn("admin\\x0a", out)

    def test_every_format_character_is_escaped(self):
        from evtxhunter.cli import _escape
        crafted = "a\U000e0041\U000e0001b\U000110bd\U0001d173\u0600\u2028\u2029\x85\u2066c"
        self.assertEqual(_escape(crafted),
                         r"a\U000e0041\U000e0001b\U000110bd\U0001d173\u0600\u2028\u2029\x85\u2066c")
        self.assertEqual(_escape("plain text, é ü 日本 · →"), "plain text, é ü 日本 · →")

    def test_an_unexpected_error_exits_2_with_an_escaped_traceback(self):
        # before, a bug raised out of main: exit 1 (which means findings) and a raw traceback
        import contextlib
        import io
        from unittest import mock
        from evtxhunter import cli
        err = io.StringIO()
        with mock.patch.object(cli, "hunt", side_effect=RuntimeError("bug \x1b]0;owned\x07 \u202e")), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(err):
            code = cli.main([str(self.dir / "Security.evtx"), "--no-color"])
        err = err.getvalue()
        self.assertEqual(code, 2)                         # the error code, not 1 (findings)
        self.assertIn("RuntimeError: bug \\x1b]0;owned\\x07 \\u202e", err)
        self.assertNotIn("\x1b", err)

    def test_unassigned_code_points_are_escaped(self):
        # U+0378 and U+2065 are unassigned in every Unicode version so far: a newer one may make them format
        # characters, so they are escaped; U+E000 is private use (Co) and stays as it is
        from evtxhunter.cli import _escape
        self.assertEqual(_escape("a\u0378b\u2065c\ue000d"), "a\\u0378b\\u2065c\ue000d")

    def test_lone_surrogates_are_escaped(self):
        # Cs, as memcore, ghost-hunter and the other tools escape it (phase-4 I7). The EVTX reader decodes UTF-16 with
        # replacement, so no lone surrogate comes from a log today; a value from elsewhere (a Sigma rule, a path)
        # printed raw would become "?" on stdout (errors="replace") and lose what it was
        from evtxhunter.cli import _escape
        self.assertEqual(_escape("a\ud800b\udfffc"), "a\\ud800b\\udfffc")
        self.assertEqual(_escape("\U0001f600"), "\U0001f600")              # a real pair is one printable character

    def test_csv_cells_cannot_be_formulas(self):
        self.cli("--csv", str(self.dir / "t.csv"))
        with open(self.dir / "t.csv", encoding="utf-8", newline="") as fh:
            cells = [v for row in csv.DictReader(fh) for v in row.values()]
        self.assertFalse([v for v in cells if v[:1] in ("=", "+", "-", "@", "\t", "\r")])
        self.assertIn("'=HYPERLINK(\"http://example.com\",\"x\")", cells)

    def test_json_is_additive(self):
        d = json.loads(self.cli("--json").stdout)
        self.assertEqual(d["schema_version"], 2)
        self.assertEqual(d["logs"][0]["incomplete"], [])
        brute = next(f for f in d["findings"] if f["rule_id"] == "brute-force")
        self.assertEqual(brute["record_ids"], list(range(10, 22)))
        self.assertIn("\x1b", d["findings"][0]["summary"])           # JSON keeps the raw value, escaped by json

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFOs are POSIX")
    def test_a_fifo_in_a_folder_is_not_opened(self):
        os.mkfifo(self.dir / "trap.evtx")
        p = subprocess.run([sys.executable, "-m", "evtxhunter", str(self.dir), "--json"], cwd=ROOT, capture_output=True,
                           text=True, encoding="utf-8", env=ENV, timeout=60)
        self.assertEqual([Path(s["path"]).name for s in json.loads(p.stdout)["logs"]], ["Security.evtx"])


class SourceHygiene(unittest.TestCase):
    def test_no_bidi_or_invisible_characters_in_the_source(self):
        bad = re.compile("[\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
        for path in [*ROOT.glob("evtxhunter/**/*.py"), *ROOT.glob("evtxhunter/**/*.json"), *ROOT.glob("tests/*.py")]:
            self.assertIsNone(bad.search(path.read_text(encoding="utf-8")), path)


if __name__ == "__main__":
    unittest.main()
