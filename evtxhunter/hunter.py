"""Run every rule and correlation over a set of logs, plus integrity checks on the logs themselves."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .correlate import Correlator, Settings
from .evtx import Event, FileInfo, ParseError, read_events
from .findings import MAX_EVIDENCE, Finding
from .rules import Rule, rank


@dataclass
class LogStats:
    path: str
    events: int = 0
    errors: int = 0
    chunks: int = 0
    dirty: bool = False
    first: datetime | None = None
    last: datetime | None = None
    bad_checksums: list[str] = field(default_factory=list)
    missing: list[tuple[int, int]] = field(default_factory=list)   # (first missing id, last missing id)
    recovered: list[int] = field(default_factory=list)             # hidden records we brought back
    incomplete: list[str] = field(default_factory=list)            # parts skipped at a work limit
    error: str | None = None
    backward_steps: int = 0                                         # write time earlier than the record before
    largest_backward_steps: list[tuple[int, int, float]] = field(default_factory=list)  # (id before, id, seconds)
    time_mismatches: list[int] = field(default_factory=list)        # ids whose event time != record write time
    truncated: list[str] = field(default_factory=list)              # the file ends before its structures do
    incomplete_script_blocks: list[dict] = field(default_factory=list)  # 4104 sets with parts missing

    @property
    def intact(self) -> bool:
        return not (self.bad_checksums or self.missing or self.recovered or self.errors or self.error
                    or self.incomplete or self.time_mismatches or self.truncated)


def missing_ranges(ids: list[int]) -> list[tuple[int, int]]:
    """Gaps inside a log's record-id sequence. Windows numbers records contiguously and a wrapped
    log drops its *oldest* records, so a hole in the middle means records were removed."""
    ids = sorted(set(ids))
    return [(a + 1, b - 1) for a, b in zip(ids, ids[1:]) if b - a > 1]


# The event log service copies the event's SystemTime into the record header: on 74,000 real records
# (System, Application, PowerShell, WMI-Activity) the two never differed. Collected events carry the source
# machine's time, so the check skips a log whose every record is in ForwardedEvents (decided per file: one
# record's Channel is as easy to edit as its time).
MISMATCH_SECONDS = 2


def time_order(written: list[tuple[int, datetime]]) -> tuple[int, list[tuple[int, int, float]]]:
    """Backward steps in write time, taken in record-id order (a wrapped log's chunks are not in time order).
    Normal on a real machine: clock corrections at boot and events logged late make hundreds of them."""
    steps = []
    ordered = sorted(written)
    for (a, ta), (b, tb) in zip(ordered, ordered[1:]):
        if tb < ta:
            steps.append((a, b, round((ta - tb).total_seconds(), 3)))
    return len(steps), sorted(steps, key=lambda x: -x[2])[:3]


PS_CHANNEL = "microsoft-windows-powershell/operational"
MAX_BLOCK_CHARS = 16 * 1024 * 1024        # one reassembled script; real split blocks are tens of KB per part


class ScriptBlocks:
    """PowerShell splits a long script block over several 4104 events (MessageNumber of MessageTotal, one
    ScriptBlockId). Each part is matched on its own as it is read; once every part is in, the joined text is
    matched again, so a string cut at a part boundary is still found. Sets still open at the end of the log
    are reported as incomplete: parts lost to rollover, deletion or a time window."""

    def __init__(self):
        self.open: dict[tuple, dict] = {}
        self.incomplete: list[dict] = []

    def add(self, event, matched: set) -> object | None:
        """Record one part; return the joined Event when this part completes its set."""
        if event.event_id != 4104 or event.channel.lower() != PS_CHANNEL:
            return None
        try:
            num, total = int(event.get("MessageNumber")), int(event.get("MessageTotal"))
        except ValueError:
            return None
        if total < 2 or not 1 <= num <= total or total > 100_000:
            return None
        key = (event.computer, event.get("ScriptBlockId"))
        block = self.open.setdefault(key, {"total": total, "parts": {}, "matched": set(), "chars": 0, "dropped": False})
        if block["dropped"] or block["total"] != total or num in block["parts"]:
            return None
        text = event.get("ScriptBlockText")
        block["chars"] += len(text)
        if block["chars"] > MAX_BLOCK_CHARS:                # shortcut: such a block is only matched part by part
            block["dropped"] = True
            block["parts"].clear()
            return None
        block["parts"][num] = (text, event)
        block["matched"] |= matched
        if len(block["parts"]) < total:
            return None
        del self.open[key]
        parts = [block["parts"][i] for i in range(1, total + 1)]
        first = parts[0][1]
        joined = Event(first.record_id, 4104, first.provider, first.channel, first.computer, first.time,
                       data={**first.data, "ScriptBlockText": "".join(t for t, _ in parts)},
                       time_source=first.time_source)
        joined.parts = [e for _, e in parts]
        joined.already = block["matched"]
        return joined

    def finish(self) -> list[dict]:
        out = [{"script_block_id": k[1], "computer": k[0], "parts_read": sorted(b["parts"]), "parts_total": b["total"],
                "record_ids": sorted(e.record_id for _, e in b["parts"].values()),
                "too_large": b["dropped"]} for k, b in self.open.items()]
        self.open = {}
        return out


def aggregate(findings: list[Finding]) -> list[Finding]:
    """Fold repeats of the same finding into one with a count and a time span."""
    merged: dict[tuple, Finding] = {}
    for f in findings:
        k = f.key()
        if k not in merged:
            merged[k] = f
            continue
        m = merged[k]
        m.count += f.count
        if len(m.record_offsets) == len(m.record_ids):             # offsets and files stay aligned with ids
            m.record_offsets += f.record_offsets[:MAX_EVIDENCE - len(m.record_ids)]
            m.record_files += f.record_files[:MAX_EVIDENCE - len(m.record_ids)]
        m.record_ids += f.record_ids[:MAX_EVIDENCE - len(m.record_ids)]
        if f.time_source != m.time_source:
            m.time_source = "mixed"
        times = [t for t in (m.time, m.last_time, f.time, f.last_time) if t]
        if times:
            m.time, m.last_time = min(times), max(times)
    return list(merged.values())


def hunt(paths: list[Path], rules: list[Rule], settings: Settings | None = None,
         since: datetime | None = None, until: datetime | None = None,
         min_level: str = "info") -> tuple[list[Finding], list[LogStats]]:
    correlator = Correlator(settings)
    findings: list[Finding] = []
    stats: list[LogStats] = []
    for path in paths:
        st = LogStats(str(path))
        stats.append(st)
        info = FileInfo(str(path))
        ids: list[int] = []
        times: dict[int, datetime] = {}
        written: list[tuple[int, datetime]] = []
        forwarded = True
        blocks = ScriptBlocks()
        source = path.name
        try:
            for event in read_events(str(path), info):
                ids.append(event.record_id)               # hidden ones too: they explain their own gap
                forwarded = forwarded and event.channel == "ForwardedEvents"
                source = f"{path.name} (recovered)" if event.recovered else path.name
                if event.written:
                    written.append((event.record_id, event.written))
                    if (event.time_source == "event_time"
                            and abs((event.written - event.time).total_seconds()) > MISMATCH_SECONDS):
                        st.time_mismatches.append(event.record_id)
                if event.time:
                    times[event.record_id] = event.time
                    st.first = min(st.first, event.time) if st.first else event.time
                    st.last = max(st.last, event.time) if st.last else event.time
                if event.time and ((since and event.time < since) or (until and event.time > until)):
                    continue
                matched = set()
                for rule in rules:
                    if rule.matches(event):
                        matched.add(rule.id)
                        findings.append(Finding(event.time, rule.level, rule.title, rule.id, rule.mitre,
                                                event.computer, rule.summary(event), source, event.record_id,
                                                event.event_id, record_offsets=[event.offset],
                                                record_files=[str(path)],
                                                time_source=event.time_source))
                joined = blocks.add(event, matched)
                for rule in rules if joined else []:
                    if rule.id not in joined.already and rule.matches(joined):   # found only across parts
                        findings.append(Finding(joined.time, rule.level, rule.title, rule.id, rule.mitre,
                                                joined.computer, rule.summary(joined) + f" · reassembled from "
                                                f"{len(joined.parts)} parts", source, joined.record_id, 4104,
                                                record_ids=[e.record_id for e in joined.parts],
                                                record_offsets=[e.offset for e in joined.parts],
                                                record_files=[str(path)] * len(joined.parts),
                                                time_source=joined.time_source))
                correlator.feed(event, source)
        except (ParseError, OSError) as e:
            st.error = str(e)
        st.events, st.errors, st.chunks = info.records, info.errors, info.chunks
        st.dirty, st.bad_checksums, st.recovered = info.dirty, info.bad_checksums, sorted(info.recovered)
        st.incomplete, st.truncated = info.incomplete, list(info.truncated)
        if ids and info.next_record_id > max(ids) + 1:            # a stale (dirty) header only lags, never leads
            st.truncated.append(f"the header's next record id is {info.next_record_id}, the last record read is "
                                f"{max(ids)}: records {max(ids) + 1}-{info.next_record_id - 1} are missing from the end")
        if forwarded and ids:
            st.time_mismatches = []
        st.incomplete_script_blocks = blocks.finish()
        st.missing = missing_ranges(ids)
        st.backward_steps, st.largest_backward_steps = time_order(written)
        findings += _integrity_findings(st, path.name, times)

    findings += correlator.run()
    findings = [f for f in aggregate(findings) if rank(f.level) >= rank(min_level)]
    findings.sort(key=_sort_key)
    return findings, stats


def _sort_key(f: Finding):
    return (f.time.timestamp() if f.time else float("-inf"), -rank(f.level))


def _ranges(ids: list[int]) -> str:
    spans, start = [], None
    for i, rid in enumerate(ids):
        if start is None:
            start = rid
        if i + 1 == len(ids) or ids[i + 1] != rid + 1:
            spans.append(str(start) if start == rid else f"{start}-{rid}")
            start = None
    return ", ".join(spans[:5]) + (" ..." if len(spans) > 5 else "")


def _integrity_findings(st: LogStats, source: str, times: dict[int, datetime]) -> list[Finding]:
    out = []
    if st.recovered:
        n = len(st.recovered)
        out.append(Finding(times.get(st.recovered[0]), "critical",
                           "Records hidden inside other records (log tampering), recovered", "hidden-records",
                           ("T1070",), "",
                           f"{n} record{'s' if n != 1 else ''} invisible to Windows recovered from slack space: "
                           f"ids {_ranges(st.recovered)}; their findings are marked '(recovered)'", source))
    if st.missing:
        total = sum(b - a + 1 for a, b in st.missing)
        shown = ", ".join(f"{a}" if a == b else f"{a}-{b}" for a, b in st.missing[:5])
        when = times.get(st.missing[0][0] - 1)
        out.append(Finding(when, "high", "Event records missing from the middle of the log", "record-gap",
                           ("T1070",), "", f"{total} record{'s' if total != 1 else ''} removed: ids {shown}"
                           + (" ..." if len(st.missing) > 5 else ""), source))
    if st.time_mismatches:
        n = len(st.time_mismatches)
        out.append(Finding(times.get(st.time_mismatches[0]), "medium",
                           "Event time differs from the record's write time", "time-mismatch", ("T1070",), "",
                           f"{n} record{'s' if n != 1 else ''} whose System/TimeCreated is more than "
                           f"{MISMATCH_SECONDS}s from the time in the record header (Windows writes the same time "
                           f"to both; an edited event time, or a log built by another tool): ids "
                           f"{_ranges(sorted(st.time_mismatches))}", source,
                           record_ids=sorted(st.time_mismatches)[:MAX_EVIDENCE]))
    if st.bad_checksums:
        out.append(Finding(None, "medium", "Log integrity checksum mismatch", "checksum-mismatch", ("T1070",), "",
                           f"{', '.join(st.bad_checksums[:5])} (edited or corrupted after it was written)",
                           source))
    if st.incomplete_script_blocks:
        n = len(st.incomplete_script_blocks)
        shown = "; ".join(f"{b['script_block_id']}: parts {','.join(map(str, b['parts_read'])) or 'none kept'} of "
                          f"{b['parts_total']}" + (" (too large to join)" if b["too_large"] else "")
                          for b in st.incomplete_script_blocks[:3])
        out.append(Finding(None, "low", "PowerShell script block logged in parts, some missing", "scriptblock-incomplete",
                           ("T1059.001",), "", f"{n} script block{'s' if n != 1 else ''} not complete in this log "
                           f"(rollover, deleted records or a time window), so only the parts were matched: {shown}"
                           + (" ..." if n > 3 else ""), source,
                           record_ids=[i for b in st.incomplete_script_blocks for i in b["record_ids"]][:MAX_EVIDENCE]))
    if st.truncated:
        out.append(Finding(None, "medium", "Log file is truncated: the events at its end are missing", "log-truncated",
                           (), "", "; ".join(st.truncated[:3]) + " (an interrupted copy or a cut file; what was there "
                           "was read)", source))
    if st.incomplete:
        n = len(st.incomplete)
        out.append(Finding(None, "medium", "Part of the log was not analysed (work limit reached)", "analysis-incomplete",
                           (), "", f"{n} chunk{'s' if n != 1 else ''} stopped at the work limit (crafted or corrupt): "
                           f"{'; '.join(st.incomplete[:3])}" + (" ..." if n > 3 else ""), source))
    return out
