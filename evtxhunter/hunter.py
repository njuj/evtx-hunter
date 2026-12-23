"""Run every rule and correlation over a set of logs, plus integrity checks on the logs themselves."""

from __future__ import annotations

from dataclasses import dataclass, field
from array import array
from datetime import datetime, timedelta, timezone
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
    sha256: str | None = None                                       # of the file as read; None if not read to its end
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


def time_order(ids: array, written: array) -> tuple[int, list[tuple[int, int, float]]]:
    """Backward steps in write time, taken in record-id order (a wrapped log's chunks are not in time order).
    Normal on a real machine: clock corrections at boot and events logged late make hundreds of them.
    `written` is in microseconds, aligned with `ids`; records without a write time are left out."""
    order = range(len(ids))
    if any(ids[i] >= ids[i + 1] for i in order[:-1]):        # read order is id order unless wrapped or repeated
        order = sorted(order, key=lambda i: (ids[i], written[i]))
    count, worst, prev = 0, [], None
    for i in order:
        if written[i] == NO_TIME:
            continue
        if prev is not None and written[i] < written[prev]:
            count += 1
            worst.append((ids[prev], ids[i], round((written[prev] - written[i]) / 1e6, 3)))
            worst = sorted(worst, key=lambda x: -x[2])[:3]
        prev = i
    return count, worst


# PowerShell 7 logs 4104 to its own channel with the same template (MessageNumber, MessageTotal, ScriptBlockText,
# ScriptBlockId, Path), per its instrumentation manifest; not checked on a real PowerShell 7 log
PS_CHANNELS = frozenset({"microsoft-windows-powershell/operational", "powershellcore/operational"})
MAX_BLOCK_CHARS = 16 * 1024 * 1024        # one reassembled script; real split blocks are tens of KB per part
MAX_LOG_CHARS = 64 * 1024 * 1024          # all sets open at once in one log: a crafted log can open thousands


class ScriptBlocks:
    """PowerShell splits a long script block over several 4104 events (MessageNumber of MessageTotal, one
    ScriptBlockId). Each part is matched on its own as it is read; once every part is in, the joined text is
    matched again, so a string cut at a part boundary is still found. Sets still open at the end of the log
    are reported as incomplete: parts lost to rollover, deletion or a time window."""

    def __init__(self):
        self.open: dict[tuple, dict] = {}
        self.incomplete: list[dict] = []
        self.done: set[tuple] = set()          # a part seen again after its set was joined (a recovered copy)
        self.kept = 0                          # characters held over all open sets

    def add(self, event, matched: set) -> object | None:
        """Record one part; return the joined Event when this part completes its set."""
        if event.event_id != 4104 or event.channel.lower() not in PS_CHANNELS:
            return None
        try:
            num, total = int(event.get("MessageNumber")), int(event.get("MessageTotal"))
        except ValueError:
            return None
        if total < 2 or not 1 <= num <= total or total > 100_000:
            return None
        if not str(event.get("ScriptBlockId") or "").strip():   # without an id, parts of different scripts would mix
            return None
        key = (event.channel.lower(), event.computer, event.get("ScriptBlockId"))   # never join across channels
        if key in self.done:
            return None
        block = self.open.setdefault(key, {"total": total, "parts": {}, "matched": set(), "chars": 0, "dropped": False,
                                           "channel": event.channel})
        if block["dropped"] or block["total"] != total or num in block["parts"]:
            return None
        text = event.get("ScriptBlockText")
        block["chars"] += len(text)
        self.kept += len(text)
        if block["chars"] > MAX_BLOCK_CHARS or self.kept > MAX_LOG_CHARS:  # shortcut: then only matched part by part
            block["dropped"] = True
            self.kept -= block["chars"]
            block["parts"].clear()
            return None
        block["parts"][num] = (text, event)
        block["matched"] |= matched
        if len(block["parts"]) < total:
            return None
        del self.open[key]
        self.done.add(key)
        self.kept -= block["chars"]
        parts = [block["parts"][i] for i in range(1, total + 1)]
        first = parts[0][1]
        joined = Event(first.record_id, 4104, first.provider, first.channel, first.computer, first.time,
                       data={**first.data, "ScriptBlockText": "".join(t for t, _ in parts)},
                       time_source=first.time_source)
        joined.parts = [e for _, e in parts]
        joined.already = block["matched"]
        return joined

    def finish(self) -> list[dict]:
        out = [{"script_block_id": k[2], "computer": k[1], "channel": b["channel"], "parts_read": sorted(b["parts"]),
                "parts_total": b["total"],
                "record_ids": sorted(e.record_id for _, e in b["parts"].values()),
                "too_large": b["dropped"]} for k, b in self.open.items()]
        self.open = {}
        return out


def aggregate(findings: list[Finding]) -> list[Finding]:
    """Fold repeats of the same finding into one with a count and a time span."""
    merged: dict[tuple, Finding] = {}
    for f in findings:
        fold(merged, f)
    return list(merged.values())


def fold(merged: dict[tuple, Finding], f: Finding) -> None:
    """Fold one finding into `merged` as it is found, so a log of a million repeats holds one finding, not a million."""
    k = f.key()
    if k not in merged:
        merged[k] = f
        return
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


def hunt(paths: list[Path], rules: list[Rule], settings: Settings | None = None,
         since: datetime | None = None, until: datetime | None = None,
         min_level: str = "info") -> tuple[list[Finding], list[LogStats]]:
    correlator = Correlator(settings)
    merged: dict[tuple, Finding] = {}
    stats: list[LogStats] = []
    for path in paths:
        st = LogStats(str(path))
        stats.append(st)
        info = FileInfo(str(path))
        # one entry per record, kept as machine integers (8 bytes each): Python lists of ids and datetimes cost
        # over 100 bytes per record, which grew with the log for a handful of lookups at its end
        ids, times, written = array("Q"), array("q"), array("q")     # ids are u64; times in microseconds or NO_TIME
        forwarded = True
        blocks = ScriptBlocks()
        source = path.name
        try:
            for event in read_events(str(path), info):
                ids.append(event.record_id)               # hidden ones too: they explain their own gap
                times.append(_micros(event.time))
                written.append(_micros(event.written))
                forwarded = forwarded and event.channel == "ForwardedEvents"
                source = f"{path.name} (recovered)" if event.recovered else path.name
                if event.written:
                    if (event.time_source == "event_time"
                            and abs((event.written - event.time).total_seconds()) > MISMATCH_SECONDS):
                        st.time_mismatches.append(event.record_id)
                if event.time:
                    st.first = min(st.first, event.time) if st.first else event.time
                    st.last = max(st.last, event.time) if st.last else event.time
                if event.time and ((since and event.time < since) or (until and event.time > until)):
                    continue
                matched = set()
                for rule in rules:
                    if rule.matches(event):
                        matched.add(rule.id)
                        fold(merged, Finding(event.time, rule.level, rule.title, rule.id, rule.mitre,
                                                event.computer, rule.summary(event), source, event.record_id,
                                                event.event_id, record_offsets=[event.offset],
                                                record_files=[str(path)],
                                                time_source=event.time_source))
                joined = blocks.add(event, matched)
                for rule in rules if joined else []:
                    if rule.id not in joined.already and rule.matches(joined):   # found only across parts
                        fold(merged, Finding(joined.time, rule.level, rule.title, rule.id, rule.mitre,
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
        st.incomplete, st.truncated, st.sha256 = info.incomplete, list(info.truncated), info.sha256
        if ids and info.next_record_id > max(ids) + 1:            # a stale (dirty) header only lags, never leads
            st.truncated.append(f"the header's next record id is {info.next_record_id}, the last record read is "
                                f"{max(ids)}: records {max(ids) + 1}-{info.next_record_id - 1} are missing from the end")
        if forwarded and ids:
            st.time_mismatches = []
        st.incomplete_script_blocks = blocks.finish()
        st.missing = missing_ranges(ids)
        st.backward_steps, st.largest_backward_steps = time_order(ids, written)
        for f in _integrity_findings(st, path.name, _TimeOf(ids, times)):
            fold(merged, f)

    for f in correlator.run():
        fold(merged, f)
    findings = [f for f in merged.values() if rank(f.level) >= rank(min_level)]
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


NO_TIME = -2 ** 63
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _micros(t: datetime | None) -> int:
    return NO_TIME if t is None else (t - _EPOCH) // timedelta(microseconds=1)


class _TimeOf:
    """times.get(record_id) over the per-record arrays; only a few records are ever looked up."""

    def __init__(self, ids: array, times: array):
        self.ids, self.times = ids, times

    def get(self, record_id: int) -> datetime | None:
        try:
            t = self.times[self.ids.index(record_id)]
        except ValueError:
            return None
        return None if t == NO_TIME else _EPOCH + timedelta(microseconds=t)


def _integrity_findings(st: LogStats, source: str, times: _TimeOf) -> list[Finding]:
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
