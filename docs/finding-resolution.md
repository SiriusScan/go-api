# Finding resolution contract

Status: version 1. This is the contract between the reporters (the Sirius agent
and scanner), the API that receives host reports, and this SDK, which stores
them. The JSON form is `contracts/report/v1/coverage.schema.json`; the fixtures
beside it are examples for the tests of every repository.

A finding becomes `resolved` only when the check that found it has run again on
the same host and has said explicitly that the safe state is there. Everything
else leaves the finding as it is.

**A stale finding is a nuisance. A real finding marked resolved is a defect.**
Every rule below prefers the first when there is doubt.

## What absence means

Nothing. A report may lack a finding because the scan ran other templates,
scripts or ports, was cancelled, timed out or lost a permission. So a report
never resolves a finding by leaving it out. It has to say which checks came back
clean. That statement is the report's **coverage**.

Coverage is a list of positive claims, built from results that were seen. A
reporter must never build it by subtraction ("what I selected, minus what
failed"), or from a scan's status, a process exit code or an empty error field.

Issue #242 suggested resolving everything a "complete" report leaves out. That
is deliberately not implemented, because no reporter can know that a report is
complete.

## Terms

| Term | Meaning |
|---|---|
| Check | What decides about a finding: one agent template or one Nmap script. |
| Check ID | Stable name with a kind prefix: `template:SSH-001`, `nse:smb2-security-mode`. |
| Revision | Fingerprint of what the check looks for. |
| Context | Who looked, and from where, as far as it can change the answer. |
| Endpoint | Protocol and port. Port 0 with an empty protocol is the host itself. |
| Observation | One stored row: host, finding ID, source, endpoint. |
| Assertion | One check in one context saying "this finding is present". An observation has one or more. |

## What a reporter sends

`coverage` is an optional object beside `host` and `source`:

```json
{
  "coverage": {
    "version": 1,
    "started_at": "2026-12-24T10:00:00Z",
    "completed_at": "2026-12-24T10:00:12Z",
    "sent_at": "2026-12-24T10:00:14Z",
    "clean_checks": [
      { "id": "template:SSH-001", "revision": "sha256:9c1f…", "context": "agent:web-01;uid:0;env:4be1…", "port": 0, "protocol": "" }
    ],
    "legacy": { "agent_id": "web-01", "findings": ["CWE-250"] }
  }
}
```

| Field | Meaning |
|---|---|
| `started_at` | Before the first check of this report started. |
| `completed_at` | After the last one ended. |
| `sent_at` | Immediately before this send attempt. A retry sets it again and changes nothing else. |
| `clean_checks` | Every check that gave an explicit negative, with its endpoint. May be empty. |
| `scan_id` | The coordinated scan (`--scan-id`) the report belongs to. See "Coordinated scans". Optional. |
| `legacy` | Only for findings stored before this contract. See "Older findings". Optional. |

All three times come from the reporter's own clock. Before each send attempt the
reporter compares the wall time and the monotonic time that passed since
`started_at`. If they differ by more than five seconds, or the process restarted
in between, the clock moved and the report is sent without `coverage`.

Each finding names the check that produced it, in its own metadata:

```json
"metadata": { "check": { "id": "template:SSH-001", "revision": "sha256:9c1f…", "context": "agent:web-01;uid:0;env:4be1…" } }
```

A reporter that supports this contract sends a report whenever it has at least
one finding **or** at least one clean check. A clean host is news.

The reporter sends its findings, if any, without `coverage` when

- the scan was cancelled;
- it ran only selected templates (`--template`, `--template-id`, `--directory` or
  `--templates`), even if each of them was clean.

Otherwise each check speaks for itself. A check that failed, timed out, was
incomplete or lost its result is not clean, and does not stop the others: a host
without Docker has no Docker configuration to read, and that says nothing about
its SSH server. Older findings need more than one clean check; see there.

### Coordinated scans

An agent that runs for a coordinated scan cannot know whether somebody cancelled
that scan meanwhile. It names the scan in `scan_id`. **The store never uses
coverage that has a `scan_id`**, whatever its value (reason `scan`). Whoever
receives the report removes the field only after confirming, immediately before
storing it, that

- this scan is the current one;
- it is neither cancelled, being cancelled nor failed, as a whole and in its agent part.

If that cannot be read, the field stays. A scan that is cancelled after this
confirmation changes nothing any more: its clean checks had finished before.

### When a check is clean

All of these must hold. If one is missing or unknown, leave the check out.

1. It started and finished by itself: not cancelled, timed out, skipped, killed,
   or ended by a panic or script error.
2. It read what it had to read. An unreachable host, a closed or filtered port, a
   missing file or program and a permission error are not clean results.
3. It found the safe state, stated explicitly. "The bad pattern did not match" is
   not enough: a removed `PasswordAuthentication` line falls back to an insecure
   default, and a failing command prints nothing.
4. It did not also find the unsafe state.

Results carry a "clean" marker that is false unless the check itself sets it at
the end of a complete evaluation. An empty error is not that marker.

### Agent templates

- **ID**: `template:<template id>`.
- **Host**: `host.hid` must agree with the agent ID before the first semicolon in the check context.
- **Revision**: SHA-256 of the canonical JSON of the finding ID and the detection
  block (logic, and each step's type, platforms and config) without `clean_regex`,
  `clean_before` and `clean_unless`, plus a version number of the detection engine
  itself. Changing those three, a description or a severity does not change what is
  detected, so it does not change the revision.
- **Context**: `agent:<host id>;uid:<effective user>;env:<fingerprint>`. The
  fingerprint is the first 16 hex digits of a SHA-256 over a fixed prefix, the
  operating system's machine ID (empty if there is none), the `HOME` that commands
  see, and `SIRIUS_TEMPLATE_SCAN_ROOT`. The parts are separated by a NUL byte.
- **Endpoint**: the host itself.

A step states its safe result with an optional `clean_regex` in its `config`:

```yaml
config:
  path: "/etc/ssh/sshd_config"
  regex: "(?i)^\\s*PermitRootLogin[\\s=]+\"?(yes|without-password|prohibit-password)"
  clean_regex: "(?i)^\\s*PermitRootLogin[\\s=]+\"?no\"?\\s*$"
  clean_before: "(?i)^\\s*Match\\s"
  clean_unless: "(?i)^\\s*Include\\s"
```

Two more fields are optional and only for `file_content`. They can only take a
clean result away:

- `clean_before`: `clean_regex` is tried only on the lines above the first line
  that matches it. Without it, the example would accept a `PermitRootLogin no`
  that applies to one user in a `Match` block.
- `clean_unless`: the step is not clean if this matches anywhere in the file, also
  below `clean_before`. In the example, an included file could set the option
  first, and the check does not read it.

A `clean_` field that is set but empty, not text or not a valid expression makes
the step not clean. All three follow the step's `multiline` setting like `regex`
does, and `clean_unless` is also tried on every single line. `regex` always sees the
whole file.

The shipped SSH templates use `clean_unless` for files that contain `Include` or
`Match`. On such a system their findings stay active after a fix.

A step is clean only when `clean_regex` is set and matches, `regex` does not
match, no other `clean_` field prevents it, and:

- `file_content`: the path is absolute and names a regular, non-empty file that
  was read completely;
- `version_cmd`: the command is an absolute path, because otherwise `PATH` or the
  working directory picks the program; it ended by itself with the expected exit
  code (the declared one, or 0), wrote nothing to stderr, and `clean_regex`
  matches its stdout.

`file_search` and `file_hash` steps are never clean in version 1. A search can
finish without having looked where the file is now, and a changed hash can be
another vulnerable build.

A template is clean when it did not match, at least one step applies to this
system, and **every** applicable step is clean, whatever its logic.

### Nmap scripts

The first rollout has no scanner coverage, so every Nmap finding stays active. The
rules below apply if a scanner sends it later.

Nmap prints nothing both when a script finds nothing and when it fails, and the
scanner silently runs again without scripts when Nmap fails. So script results
are not coverage, with one exception that states the safe result itself:

- **ID**: `nse:smb2-security-mode`. **Revision**: SHA-256 of the script file that
  was run. **Endpoint**: the host itself.
- **Context**: `smb:445` or `smb:139`, the port the script talks to, taken from
  the same Nmap result (445 if open, otherwise 139). No check and no coverage if
  neither is open there or the `smbport` argument is set.
- **Clean** only if the run that included the scripts exited 0 and was not
  replaced by the fallback, its XML says `finished exit="success"` and holds
  exactly the one submitted host, the script's revision is on the scanner's
  reviewed list, and the output has the whole line `Message signing enabled and
  required` and none of the script's other verdict lines.

All other Nmap findings stay active.

### Scribe modules

No Scribe coverage in version 1. An audit of the shipped modules found that every
module that can return `not_vulnerable` can also do so without having shown the
safe state, for example after a failed connection, on a generic error page or
because of an argument. A module can be admitted later, by exact source hash,
once every path to its negative verdict needs a complete, valid answer that shows
the safe state.

## What the store does

Everything happens inside the existing report transaction. If any part of the
report fails, nothing changes. For each finding the store first locks and reads
the row, then decides, then writes the row and its `check_state` together. An
ignored finding writes nothing at all, not even `last_seen`. Clean checks are
applied after all findings, with the rows locked in the order of finding ID, port
and protocol.

Each observation keeps its assertions in `check_state`. Several checks can assert
one finding: five of the shipped templates report `CWE-732`. **The finding stays
active while any of them still stands.** An assertion holds:

| Field | Meaning |
|---|---|
| key | Check ID and context. For a finding without a valid `metadata.check`, a legacy or unattributed entry; see "Older findings". |
| `revision` | The revision that last found it. |
| `standing` | Whether the check still says the finding is there. |
| `detected_at` | When it last said so. |
| `clear_after` | Only a clean run that **started** after this moment counts. |
| `clock_offset` | The server's time minus `sent_at` of the report that set `clear_after`. Absent if `clear_after` is a time of the server. |

**Coverage is accepted** when it is valid and `sent_at` is within five minutes of
the server's clock, in either direction. Otherwise the report is stored as if it
had no coverage.

**Two clocks.** The clock offset shows whether two reports used the same clock. If
their offsets differ by at most five seconds, their times are compared directly.
If not, the clock was moved, there are two reporters, or a delivery was slow. Two
accepted clocks can be ten minutes apart, so then one time counts as later than
another only if it is more than ten minutes later.

For example, a clock four minutes fast says 9 when it is 5, and one four minutes
slow says 6 when it is 10. A clean run started at "9" does not clear a finding
from "6", whichever report arrives first.

**A finding** makes its check's assertion stand, and the observation `active`.
With accepted coverage, `detected_at` and `clear_after` become `completed_at`, and
the clock offset is stored. Without it, `detected_at` is the server's time and
`clear_after` is five minutes later, without an offset. The same `clear_after` is
used when `completed_at` is not later than the old one by the rule for two clocks:
everything received so far happened before now. If the observation was resolved it
is reopened: `first_seen` and `resolved_at` stay and `reopened_at` is set.

A finding is ignored only with accepted coverage, and only when its check already
has an assertion in the same context and one of these is true:

- It has the same revision and exactly the stored `detected_at`: a retry, also one
  that arrives after the resolution.
- The assertion stands, the clock is the same, and the finding is not newer than
  `detected_at`: a late older report.
- The assertion was cleared, the clock and the revision are the same, and the
  finding is older than `clear_after`: a late report. The clean run started after
  it, by the same clock.
- The finding is more than ten minutes older than `detected_at`, or than
  `clear_after` if the assertion was cleared by the same revision. A cleared
  assertion never suppresses a detection from another revision.

Different standing revisions without a provable order leave an unattributed
assertion, including simultaneous detections and reports without coverage.

In every other case the finding counts. A late report from another clock may then
reopen a finding until a later clean run, but a new detection is not taken for an
old one.

A retry must therefore keep `completed_at` and every `metadata.check` and set only
`sent_at` again. A report without accepted coverage has no time that can be
compared, so its retry counts as a new detection and reopens a resolved finding.

A detection must never be lost because a clock moved. If the assertion's
`detected_at` or `clear_after` is more than five minutes ahead of the server's
clock, a clock was wrong when it was written. The finding is then never ignored
and is stored by the rule for reports without coverage, which may in this one
case move `clear_after` back.

**A check that reports a finding is not clean.** Before anything is cleared, the
store drops every clean check whose ID is named by a finding of the same report,
whatever finding ID, revision or context that finding has, and even if the finding
itself is ignored. The ports must be equal, or one of the two must be the host
itself. The ID is taken from `metadata.check.id`, `metadata.template_id` and
`metadata.script`, also if the rest of `metadata.check` is not valid. So a check
that now reports `V2` never clears the `V1` it reported before.

**A clean check** clears an assertion when all of these are true:

- the observation belongs to the same host, resource scope and source name as the
  report;
- endpoint, check ID, context and revision are equal;
- `started_at` is later than `detected_at`, and later than `clear_after` by the
  rule for two clocks.

The assertion then stops standing, its `clear_after` becomes `started_at`, and the
clock offset of the clean report is stored. A
later clean run moves it forward again. When a clean check of this report met all
of these for an assertion of the observation, standing or not, and no entry
stands any more, an `active` observation becomes `resolved` and `resolved_at` is
set. `last_seen` does not move: it still says when
the finding was last observed.

**`false_positive` is a human decision.** Neither a finding nor a clean check
changes that status. The assertions underneath are kept up to date.

### Older findings

Observations stored before this contract, and those from reporters that send no
`metadata.check`, may still name their check. They get a **legacy** entry:

| Finding | Entry |
|---|---|
| has `metadata.template_id`, and the report names its host ID | legacy: `template:<id>`, context `agent:<host id>` |
| anything else, or no snapshot | unattributed: nothing ever clears it automatically |

Old SMB signing findings are unattributed too: they do not say whether the script
talked to port 445 or 139, so no clean check is known to be about the same port.

The migration writes legacy entries for the existing rows of the first kind,
with the host's current host ID. They stand, with the row's `last_seen` (or the
time of the migration) as `detected_at` and five minutes later as `clear_after`.
Every other row without `check_state` gets an unattributed entry, dated the same
way, before it is first changed. A new finding never removes the legacy or
unattributed entry that is already there.

Several templates can share one finding ID, and such a row kept only the last one.
So one clean template is not enough. A legacy entry is cleared only when all of
these are true:

- its check is in `clean_checks` for the same endpoint, and the time rule holds;
- `legacy.agent_id` is there, and is the host ID in the entry's context;
- the report's own host ID (`host.hid`) is the same;
- the context of that clean check starts with `agent:<legacy.agent_id>;`;
- the finding ID is in `legacy.findings`.

If the agent IDs disagree anywhere, the entry stays.

A reporter may list a finding ID there only if every check it has that can report
that ID was clean, found it, or has no step for this system. An old row does not
say which user or folder its agent looked at, and the agent must know that it has
every template. So for the agent all of these must hold too:

- every template that can report the ID has only `file_content` steps with an
  absolute path, and `SIRIUS_TEMPLATE_SCAN_ROOT` is not set;
- no template that can report the ID failed, was incomplete or lost its result;
- the run used every template, not `--template`, `--template-id` or `--directory`,
  and every template file loaded;
- the server's last manifest, stored as received, is not empty, has exactly as
  many entries as its own total says, and each of its templates was run.

`check_state` also records the `last_seen` it belongs to, cut to whole
microseconds in both places. If a row's `last_seen` is different, something that
does not know this contract has written it, and an unattributed entry is added.

### Exact rules

| Topic | Rule |
|---|---|
| Source | Equal `source.name`, compared exactly. Version and config do not matter. |
| Endpoint | Port 0 with protocol `""`, or port 1 to 65535 with `tcp`, `udp` or `sctp`, lower case. |
| Check ID, context, finding ID, agent ID | 1 to 200 characters, printable, no surrounding spaces. |
| Revision | `sha256:` and 64 lower-case hex digits. |
| Sizes | At most 5000 clean checks and 5000 legacy findings. |
| Times | RFC 3339 with an offset, compared in microseconds. `started_at` ≤ `completed_at` ≤ `sent_at`. |
| Equal times | A clean run must start strictly later. |
| A check that is both clean and in a finding | The finding wins. The clean check is dropped for every finding ID. |
| Entries per observation | At most 32. The oldest entry that does not stand makes room. If all stand, the new one is stored as the unattributed entry, of which there is at most one, outside the 32, and which is never removed. |
| Unknown fields | Ignored. An unknown `version` makes the coverage unusable. |

### Bad or missing coverage

Coverage that breaks a rule above is never applied in part. The rest of the
report is stored as if it had none, because losing the findings would be worse.
The result says what happened, and the HTTP API returns it:

```json
"coverage": { "status": "applied" }
"coverage": { "status": "ignored", "reason": "clock" }
"coverage": { "status": "absent" }
```

Reasons are `invalid`, `version`, `scan` and `clock`. Reports without `coverage` are
stored as they always have been, with one exception: they no longer change a
`false_positive` status.

## The tests of issue #242

| Suggested test | Behaviour here |
|---|---|
| 1. Reported in consecutive scans | Stays `active` |
| 2. Absent from a later complete report | `resolved` if its check is in `clean_checks`; otherwise unchanged |
| 3. Other sources | Not affected |
| 4. Other hosts | Not affected |
| 5. Empty complete report | Resolves what its `clean_checks` cover, and nothing else |
| 6. Detected again | `active` again, same `first_seen` |
| 7. Failed transaction | Nothing changes |
| 8. Partial report | Checks that did not run clean change nothing. A scan of selected templates resolves nothing |
| 9. Scoped report | Global findings are not affected |

## What can still go wrong

- "Resolved" means the check found the safe state it looks for. It does not mean
  the host is safe. The SSH templates read `/etc/ssh/sshd_config` only. They call
  nothing clean if it has an `Include`, but they do not find a problem in an
  included file either, and options given to `sshd` on its command line are not seen.
- The store trusts the reporter. Anyone holding a service API key can already
  write findings for any source, and can now claim coverage for it.
- A Sirius host is an IP address. If the address moves to another machine, a clean
  SMB check there clears the old machine's finding. Agent findings are protected
  by their context.
- A legacy entry knows only the last template of its row and the last agent that
  reported for its address before the upgrade, even if that report was only a
  status message. If two machines with agents shared one address, the clean result
  of one can clear the other's old finding. If a template that also found the
  problem has been deleted since, nobody re-tests it.
- Clock offsets include the time of the delivery. If a slow delivery hides the
  difference between two clocks, their times are compared directly. Delay can
  also mask a reporter more than five minutes fast and defeat the safety margin
  on older rows. Keep reporter clocks synchronized and requests short.
- If a clock is moved by at most five seconds between two runs, a detection and a
  clean run within those seconds can be put in the wrong order. The next run
  reports the problem again.
- A cancellation counts from the moment it is recorded in the scan state. The UI
  and the API send the stop command first and record it right after, so a report
  that arrives in between can still resolve what it checked.
- If the server's own clock jumps by minutes between two reports, or two runs with
  different template revisions overlap, the order of a detection and a clean run
  can be wrong until the next run.
- A file that is edited while the agent reads it can look safe before the edit is
  finished. The next run reports the problem again if it sees one.
- A template author who writes a wrong `clean_regex` is believed.

## Known gaps, all on the safe side

These findings stay active although the cause may be gone:

- Scribe findings and, in the first rollout, all Nmap findings;
- SSH findings on systems whose `sshd_config` has an `Include` or a `Match`;
- templates without `clean_regex`, and those that search files or compare hashes;
- `version_cmd` templates whose command is not an absolute path;
- everything while only selected templates are run;
- the coordinated scan failed elsewhere, or another scan started, before the report was stored;
- findings from before the upgrade, unless their templates only read fixed files;
- the setting, file or program was removed instead of being set to the safe value;
- the check was deleted, or changed what it detects, before it ran clean;
- the agent now runs under another host ID, user, home folder or machine, or the
  host has another IP address;
- the reporter's clock is wrong by more than five minutes.
