# Changelog

## Unreleased

### Added
- JSON: each log has `sha256`, the SHA-256 of the bytes read, hashed while parsing (no second read); `null`
  when the file was not read to its end (missing, refused, not an EVTX file). Additive: `schema_version` stays 2.

### Errors
- An unexpected error (a bug) now exits 2, the documented error code, with Python's traceback escaped like the
  rest of the output. Before, it left main: exit 1, which means findings, and the traceback, which can quote
  the input, raw on stderr.

### Parser
- A chunk whose header does not count the records walked, whose last-record offset is not the last record walked, or
  that lacks its signature while the file header lists it (or it holds data) is now an integrity problem
  (`bad_checksums`: `chunk N record count`, `chunk N last-record offset`, `chunk N signature`; the log is not
  `intact`). Before, the newest records of a chunk zeroed with both checksums recomputed, or a damaged chunk
  signature, read as an intact log. A record whose template is empty is unreadable; it read as an event with no
  fields. None of the checks fires on 122 real exported logs (262,519 records) or SigmaHQ's 474 regression logs.
- REAL32 and REAL64 values print as Windows prints them (`%.7g` / `%.15g`, three-digit exponent, `1.#INF`,
  `1.#QNAN`, `-1.#IND`, `1.#SNAN`) and SYSTEMTIME values to 100 ns (`.9400000Z`), as FILETIME already was.
  Before, `0` read as `0.0`, `0.0160000007599592` as `0.01600000075995922` and `...25.9400000Z` as `...25.940Z`:
  1,090 values in 4 of 122 real logs exported on one Windows 11 machine differed from `wevtutil`.

### Terminal safety
- A usage error printed the argument argparse quotes back raw: an unknown option such as a file name that starts with
  `-` could carry terminal escapes or bidi marks to stderr. The error text is now escaped like the rest of the output.
- Rule and Sigma file errors, the "Sigma <file>: N rules loaded" line and the "no such file or directory" line
  printed their text raw on stderr (a rule id, a skip reason or a path can hold escapes); they are escaped now.
- Unassigned code points (Unicode category Cn, for example U+0378) print escaped too: which code points are
  assigned depends on the Python's Unicode version, and a newer Unicode may make one a format character.
  Private-use characters stay as they are. `--json` already escaped them.
- A lone surrogate (Unicode category Cs) prints escaped (`\ud800`) like the other categories. The EVTX reader never
  produces one; a value from elsewhere (a rule file, a path) printed raw became `?` and lost what it was.
- The text report escapes by Unicode category (Cc, Cf, Zl, Zp) instead of a fixed list, so tag characters
  (U+E0000-U+E007F) and other format characters are escaped too.

### Script block reassembly
- Each `incomplete_script_blocks` entry names its `channel` (new field), so an open PowerShell 7 set and an
  open Windows PowerShell set can be told apart.
- PowerShell 7: 4104 events in `PowerShellCore/Operational` are reassembled and matched by the six built-in
  4104 rules and Sigma `ps_script` rules, as in Windows PowerShell's channel (same template per PowerShell 7's
  instrumentation manifest; tested on synthetic events only). Sets are keyed by channel too, so parts from the
  two channels are never joined. Before, PowerShell 7 script blocks were not read at all.
- At most 64 M characters of unjoined 4104 parts are kept per log; a set past that is matched part by part and
  reported with `too_large`, as a set over 16 M characters already was.
- A part seen again after its set was joined (a recovered copy) no longer opens a set that is reported incomplete.
- Parts without a `ScriptBlockId` are matched on their own and never joined.

### Memory
- Rule hits are folded as they are found, and per-record ids and times are kept as 8-byte integers: a 300 MB
  log went from a 764 MB to a 531 MB peak working set. Output is byte-identical.

### Output order
- Logs are read in path order, so a finding folded across logs and the order of findings at the same time no
  longer depend on the order the logs were named in.

### Docs
- README: "Time fields in regtrace and evtx-hunter", the same note in both tools, saying what every time field
  in the JSON is (event, last-write, file-modified) so the two can share one timeline.

### Output
- Findings carry `record_offsets` (file offset of each evidence record, aligned with `record_ids`) and
  `time_source` (`event_time`, `record_written` or `mixed`). JSON and CSV gain the two fields; nothing is renamed.

### Detection
- `ps-classic-encoded-host` no longer takes superlinear time on an event whose HostApplication word repeats
  `powershell`: the part up to the first `powershell`/`pwsh` is matched once instead of being retried for every later
  one in the same word. 3,200 repetitions took 3.36 s (0.3.0 said 1.3 s on a faster run), now 0.001 s. It matches the
  same strings with the same spans as before (6,006 generated and known cases). Many `hostapplication=` starts on
  one line still cost time in proportion to their number times the line length (about 2 s at 32,000 characters).
- `time-mismatch` (medium): a record whose event time and header write time differ by more than 2 s (none on
  74,141 real records). The log is no longer `intact`; ids in JSON `time_mismatches`.
- Per log, `backward_steps` and `largest_backward_steps`: write times that go back in record-id order. Counted,
  not alerted on: a normal System log had 479.
- Rules `scheduled-task-updated` (low) and `scheduled-task-updated-suspicious` (high) for 4702, read from
  `TaskContentNew` with the same words and System32 rundll32 exception as the 4698 rules;
  `service-suspicious-security` (high) for 4697, with the words of the 7045 rule; `wmi-consumer-command` (high)
  and `wmi-permanent-subscription` (low) for WMI-Activity 5861. As with 4698 and 7045, the plain rule stays quiet
  when the suspicious one fires, so `service-installed-security` now skips 4697 events that
  `service-suspicious-security` reports.

### Sigma
- `''` matches a field that is present and empty. Before, it matched nothing, so a selection on an empty field never
  fired and a filter on one never applied. A missing field is still only `null`.
- Keywords with `|all` match when each keyword is somewhere in the event, in any field. Before, every keyword had to
  equal the same whole field, so a rule with two different keywords could not match.

### Sysmon
- Rules for Sysmon 13 (`sysmon-run-key-set` medium, `sysmon-hijack-key-set` high), 11 (`sysmon-startup-folder-file`
  medium) and 3 (`sysmon-lolbin-network` medium). Sysmon 1 was already covered by the process-creation rules.

### Script blocks
- PowerShell 4104 events split over several parts are joined by `ScriptBlockId` once all parts are read and
  matched again; sets with parts missing are listed in `incomplete_script_blocks` and reported as
  `scriptblock-incomplete` (low).

### Review fixes
- A finding folded across logs listed offsets without saying which log each was in; `record_files` now names it,
  aligned with `record_offsets` (CSV joins it with `;`).
- The ForwardedEvents exception to `time-mismatch` is decided per file (every record ForwardedEvents), not per
  record, so editing one record's Channel no longer hides its edited time.
- Records cut from the end with the header's chunk count lowered to match were not seen; the header's next record
  id is now compared with the last record read.

### Damaged files
- A truncated log was read silently: a file ending inside a chunk only showed up as a records checksum mismatch
  ("edited or corrupted"), and one ending inside a chunk header, or with fewer chunks than its header lists, showed
  nothing. Each case is now named in JSON `truncated`, the log is not `intact`, and the `medium` finding
  `log-truncated` says the events at its end are missing.

## 0.3.1

### Output
- Text output: the status symbols (heavy X, check mark, warning sign, bullet) are gone; the severity word
  carries the level, and a log is shown as `intact` or with its problems in plain words. JSON and CSV output are
  unchanged.

## 0.3.0

### Security
- Deep nesting crashed the whole run: elements nested 4,000 deep, or embedded XML values holding each other
  2,500 deep, raised `RecursionError` and no log after it was read. Nesting is now limited to 64 (real
  logs measured: 4) and a deeper record is counted as unreadable.
- Amplification: a template naming one embedded XML value 4,000 times, with that value using the same
  template, made one 64 KiB chunk take over 15 minutes (it was stopped there). Embedded XML is now
  expanded once per record, and every record and chunk has a work budget (65,536 and 262,144 units;
  the most measured on real logs is 438 and 6,492). The costliest crafted chunk built takes 0.6 s; a
  normal one takes 13 ms. A chunk that hits the budget is cut and reported, never silently dropped.
- 30,000 repeated `Data` names took over 15 minutes (each repeat searched `Data_2`, `Data_3`… from the
  start); now 0.4 s.
- An element inside an embedded XML value used as text raised `TypeError` and ended the run.
- One damaged record header (wrong magic or size) dropped the rest of its chunk without an error: a
  10-record log reported 2 or 3 events and "intact", and the log-cleared event after the damage was not
  seen. The damaged header is now counted as unreadable and the walk resumes at the next intact record,
  on the 8-byte boundaries records start on, also when a size that is not a multiple of 8 left it between two.
- A free-space offset out of range skipped the records checksum, so an edited record went unreported.
  It is now a checksum problem (`chunk N free-space offset`).
- Sigma: YAML nested 1,500 deep and conditions with 3,000 `not` or parentheses crashed the run with
  `RecursionError`; they are now skipped and counted. A chain of 3,000 `and` loaded but overflowed the
  stack on the first event; chains are now flat. Wildcards with a star inside (`*a*b*`) were one regex
  that backtracked for over 5 minutes on a 32,000-character command line; they are now matched piece by
  piece in linear time, with the same results (checked against the old regex on 240,000 random cases).
- Two built-in regexes were slow on crafted field values: `ps-classic-encoded-host` took 15.6 s on one
  32,000-character event (over a minute on another shape) and `lsass-memory-dump` 2.4 s. Both are
  rewritten to equivalent forms: 0.004 s and 0.001 s on those lines. The worst shape found for the
  PowerShell one (3,200 `powershell` in one word) still takes 1.3 s, down from over a minute.
- Correlation: finding the logon after each brute-force burst scanned every logon, so 2,000 bursts over
  100,000 logons took 55 s; it is now an indexed lookup (1.2 s). Each kept logon held the whole event
  (1,183 bytes); it now keeps the nine fields correlations read (535 bytes).
- Terminal injection: a command line or user name could carry escape sequences (retitle or clear the
  terminal), a bidi override (reverse a file name) or a newline (a user name in a brute-force summary
  added a fake finding line). Event fields are escaped in the text report (`\x1b`, `\u202e`, `\x0a`).
- CSV formula injection: a `Computer` value such as `=HYPERLINK(...)` was written as a formula. Cells
  starting with `=`, `+`, `-`, `@`, tab or carriage return now get a leading `'`.
- Only regular files are read from a folder, so a FIFO or device named `*.evtx` is skipped.

### Detection
- Windows' own scheduled tasks (`%windir%\system32\rundll32.exe` on a System32 DLL entry point) were
  reported as `high` suspicious tasks; they are now *Scheduled task created* (`medium`). rundll32 tasks
  with any other argument (a script, a DLL in a user folder or on a share) stay `high`.
- Every existing detection is unchanged: the demo, SigmaHQ's 474 regression logs (with the built-in
  rules and with SigmaHQ's Windows rules) and 50,000 generated records give the same findings as 0.2.0.
  SigmaHQ at `698f091`: 2,382 of 2,427 rules load and 444 of 446 regression logs match exactly, with the
  same per-rule counts as 0.2.0.

### Known limitations
- The work limits bound cost, not intent: a log built to hit them takes about 0.6 s per chunk (about
  2.6 hours for 1 GB) and the rest of each such chunk is not analysed. It is reported as incomplete.
- Regexes in user rules (`re`, Sigma `|re`) run as written; Python's `re` has no timeout.
- A rundll32 task with a bare DLL name (`x.dll,Entry`) counts as Windows' own form, so a DLL planted
  in the task's working folder would be reported only as *Scheduled task created*.
- The limits were calibrated on SigmaHQ's regression logs, the demo and generated logs, not on a large
  production Security log.

### Output
- JSON `schema_version: 2`, additive: `incomplete` per log and `record_ids` per finding (the records
  behind a folded or correlated finding, up to 100). CSV gains a `record_ids` column.
- A log cut at a work limit is shown as *not fully analysed*, is no longer `intact`, and gets the
  `medium` finding `analysis-incomplete`.
