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

A cancelled scan sends its findings, if any, without `coverage`.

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
- **Revision**: SHA-256 of the canonical JSON of the finding ID and the detection
  block (logic, and each step's type, platforms and config) without `clean_regex`
  and `clean_before`, plus a version number of the detection engine itself.
  Changing those two, a description or a severity does not change what is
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
```

`clean_before` is optional and only for `file_content`: `clean_regex` is tried
only on the lines above the first line that matches it. Without it, the example
would accept a `PermitRootLogin no` that applies to one user in a `Match` block.
Both follow the step's `multiline` setting like `regex` does; `regex` always sees
the whole file.

A step is clean only when `clean_regex` is set and matches, `regex` does not
match, and:

- `file_content`: the path is a regular, non-empty file that was read completely;
- `version_cmd`: the program ended by itself with the expected exit code (the
  declared one, or 0), wrote nothing to stderr, and `clean_regex` matches its
  stdout.

`file_search` and `file_hash` steps are never clean in version 1. A search can
finish without having looked where the file is now, and a changed hash can be
another vulnerable build.

A template is clean when it did not match, at least one step applies to this
system, and **every** applicable step is clean, whatever its logic.

### Nmap scripts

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

**Coverage is accepted** when it is valid and `sent_at` is within five minutes of
the server's clock, in either direction. Otherwise the report is stored as if it
had no coverage.

**A finding** makes its check's assertion stand, and the observation `active`.
With accepted coverage, `detected_at` and `clear_after` become `completed_at`.
Without it, `detected_at` is the server's time and `clear_after` is five minutes
later, because two clocks will be compared. `clear_after` never moves back. If
the observation was resolved it is reopened: `first_seen` and `resolved_at` stay
and `reopened_at` is set.

A finding is ignored only with accepted coverage, and only when it is

- not newer than the same check's standing assertion (a retry, or a late older
  report), or
- more than ten minutes older than the `clear_after` of a check that no longer
  stands. Two accepted clocks can be ten minutes apart.

A detection must never be lost because a clock moved. If the assertion's
`detected_at` or `clear_after` is more than five minutes ahead of the server's
clock, a clock was wrong when it was written. The finding is then never ignored
and is stored by the rule for reports without coverage, which may in this one
case move `clear_after` back.

**A clean check** clears an assertion when all of these are true:

- the observation belongs to the same host, resource scope and source name as the
  report;
- endpoint, check ID, context and revision are equal;
- `started_at` is later than both `detected_at` and `clear_after`.

The assertion then stops standing and its `clear_after` becomes `started_at`. A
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
| `metadata.script` is `smb2-security-mode` and the source is `nmap` | legacy: `nse:smb2-security-mode`, no context |
| anything else, or no snapshot | unattributed: nothing ever clears it automatically |

The migration writes legacy entries for the existing rows of the first two kinds,
with the host's current host ID. They stand, with the row's `last_seen` (or the
time of the migration) as `detected_at` and five minutes later as `clear_after`.
Every other row without `check_state` gets an unattributed entry, dated the same
way, before it is first changed. A new finding never removes the legacy or
unattributed entry that is already there.

Several templates can share one finding ID, and such a row kept only the last one.
So one clean template is not enough. A legacy entry is cleared when its check is
in `clean_checks` for the same endpoint, the time rule holds, `legacy.agent_id`
is the host ID in its context (or both are absent), and the finding ID is in
`legacy.findings`.

A reporter may list a finding ID there only if every check it has that can report
that ID was clean, found it, or has no step for this system. An old row does not
say which user or folder its agent looked at, and the agent must know that it has
every template. So for the agent all of these must hold too:

- every template that can report the ID has only `file_content` steps with an
  absolute path, and `SIRIUS_TEMPLATE_SCAN_ROOT` is not set;
- the run used every template, not `--template`, `--template-id` or `--directory`,
  and every template file loaded;
- the server's last manifest, stored as received, is not empty, has exactly as
  many entries as its own total says, and each of its templates was run.

For the scanner the list is `smb2-security-mode` when that check is clean,
because no other check reports it.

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
| A check that is both clean and in a finding | The finding wins, because the run started before it ended. |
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

Reasons are `invalid`, `version` and `clock`. Reports without `coverage` are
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
| 8. Partial report | Checks that did not run clean change nothing |
| 9. Scoped report | Global findings are not affected |

## What can still go wrong

- "Resolved" means the check found the safe state it looks for. It does not mean
  the host is safe. The SSH templates read `/etc/ssh/sshd_config` only and do not
  follow `Include`, so a file in `sshd_config.d` can still allow what the main file
  forbids. They are as blind when they look for a problem.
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
- If a reporter's clock is moved back by less than five minutes between two runs
  and their reports also arrive in the wrong order, the clean one can win.
- A template author who writes a wrong `clean_regex` is believed.

## Known gaps, all on the safe side

These findings stay active although the cause may be gone:

- Scribe findings, and all Nmap findings except SMB signing;
- templates without `clean_regex`, and those that search files or compare hashes;
- findings from before the upgrade, unless their templates only read fixed files;
- the setting, file or program was removed instead of being set to the safe value;
- the check was deleted, or changed what it detects, before it ran clean;
- the agent now runs under another host ID, user, home folder or machine, or the
  host has another IP address;
- the reporter's clock is wrong by more than five minutes.
