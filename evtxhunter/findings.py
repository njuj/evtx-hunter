from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

MAX_EVIDENCE = 100


@dataclass
class Finding:
    time: datetime | None
    level: str
    title: str
    rule_id: str
    mitre: tuple
    computer: str
    summary: str
    source: str
    record_id: int | None = None
    event_id: int | None = None
    count: int = 1
    last_time: datetime | None = None
    record_ids: list = field(default_factory=list)   # the records behind it, up to MAX_EVIDENCE
    record_offsets: list = field(default_factory=list)  # file offsets of single-event evidence, same order
    record_files: list = field(default_factory=list)    # the log file of each of those offsets, same order
    time_source: str | None = None                   # what `time` is: event_time, record_written

    def __post_init__(self):
        if not self.record_ids and self.record_id is not None:
            self.record_ids = [self.record_id]
        if self.time_source is None and self.time is not None:
            self.time_source = "event_time"

    def key(self) -> tuple:
        return (self.rule_id, self.computer, self.summary)
