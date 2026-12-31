# Runtime cold-start cost measurement

`runtime_protocol start` verifies realm integrity before it publishes
readiness (`discovery.json` in the support root). On the realm reported in
[banodoco/astrid-dev#5373](https://github.com/banodoco/astrid-dev/issues/5373)
(18 projects, 23 timelines, 2,679 `command_idempotency` rows, 301 objects,
about 175 MB `realm.sqlite3`) that took about 199 s of CPU, and a competing
`runtime_protocol doctor` — the command a premature `astrid status` runs —
doubled the CPU. The harness below makes that cost reproducible on a hosted
runner and attributes it to named startup stages. It measures only: no
verification behaviour, budget or deadline changes with it.

## Timing receipts

Set `ASTRID_RUNTIME_STARTUP_DIAGNOSTICS=1` in the Runtime's environment.
The daemon then writes one `runtime.startup.timing` line to stderr after it
publishes readiness, and `runtime_protocol doctor` writes one
`runtime.doctor.timing` line after one inspection. Both installed launchers
route the daemon's stderr to the Runtime log (`runtime.log`), so the receipt
lands there. Without the variable every timing call is a no-op.

Each line is a bounded JSON object:

| Field | Meaning |
| --- | --- |
| `outcome` | `ready` for a startup that published readiness, `failed` for one that raised, the report status for doctor |
| `wall_ms` | Monotonic time from the first stage boundary to the receipt |
| `timings_ms` | Inclusive duration of every stage; a parent contains its children |
| `exclusive_timings_ms` | `wall_ms` partitioned once: each interval goes to the innermost active stage, time outside every stage to `unattributed` |
| `stage_spans_ms` | `start_ms`, `end_ms` and `duration_ms` of each stage, relative to the receipt origin |

Stages nest like this (two spaces per level):

```
startup_identity  process_control  provider_load        daemon preparation
service_open                                            RuntimeService(root)
  realm_admission                                      RealmStore(root)
    admission_lock  owner_lock                        directory fence, owner.lock
    realm_inspection                                   inspect_realm()
      snapshot_copy                                   WAL-aware copy of realm.sqlite3
      integrity_report                                 _integrity_report()
        sqlite_quick_check  foreign_key_check  schema
        cas_objects  cas_orphans                      hashing and orphan scan in the deep tier only
        event_chain  timeline_event_chain  relational_rows   deep tier only (untrusted realm)
        revision_closure  managed_outputs  catalog
        timeline_history                              accepted-history scan of every commit
    open_connection  history_guards  revision_page_index
    admission_state
    deferred_history                                  only when the scan exceeded the budget
  realm_session                                        boot epoch, recovery, TEMP tables
  startup_recovery                                     CAS journals, abandoned uploads
credentials  http_bind  catalog_register  discovery_publish  http_serve
```

Doctor writes `realm_inspection` with the same `snapshot_copy` and
`integrity_report` children. `timeline_history` is the accepted-history scan
(`TimelineCommitStore.integrity_errors`): every accepted commit is replayed
against its own revision, so a timeline's cost grows with the square of its
commit count. It runs on every start and every doctor, trusted previous
verification or not.

## Reproduce it on a hosted runner

Dispatch the **Cold-start cost** workflow (`.github/workflows/cold-start.yml`).
It runs on `ubuntu-latest`, generates the realm, measures the three cases and
writes the summary tables to the job summary and the JSON report to an
artifact. The `scale` input shrinks the realm (`0.1` is about a tenth of the
receipts); `1.0` is the reported shape.

The same two scripts run locally (Linux or macOS; child CPU time comes from
`os.wait4`):

```bash
python scripts/cold_start_realm.py --root /tmp/cold-start/realm
python scripts/cold_start_measure.py --realm /tmp/cold-start/realm \
    --output /tmp/cold-start/cold-start.json
```

### Generator: `scripts/cold_start_realm.py`

Every row is written through the real Runtime service, so the realm passes
real startup admission. Projects and timelines are created through the
service, objects through project ingest, and each timeline's history through
the real commit port with the smallest provider the port accepts: one
`doc.patch` per commit that appends one note to the parent payload, so every
accepted revision stores a larger canonical document as real editing does.
The Agent's authoring provider is not needed.

`--receipts` is the number of `command_idempotency` rows. The defaults
reproduce the reported shape:

| Written | Count |
| --- | ---: |
| Projects (`project.create` receipts) | 18 |
| Timelines (`timeline.create` receipts) | 23 |
| Bootstrap publications (`parent_composition.publish`) | 23 |
| Objects (`object.ingest` receipts, 64 KiB each, 19.7 MB CAS) | 301 |
| Timeline commits (`timeline.commit` receipts): 9 timelines with 100, 14 with 101 | 2,314 |
| `command_idempotency` rows in total | 2,679 |
| `realm.sqlite3` | 167.1 MB |

Each commit appends a 71-byte note (`--note-bytes`), calibrated so the database lands
within 5% of the reported 175 MB (167.1 MB written). The realm is left as a clean
shutdown. The shape actually written (row counts per table and per receipt
kind, database and CAS bytes, generation seconds) is printed and written to
`<root>.shape.json`; generation took 681 s on two vCPUs.

### Measurement: `scripts/cold_start_measure.py`

The seed realm is never started or modified. Every case copies it, starts the
copy with the real `python -X utf8 -m runtime_protocol start` entrypoint and
the arguments the installed launcher passes — the 600 s admission budget, an
owner lock, a bootstrap token and a rotating log — and records the wall time
from spawn to `discovery.json`, the daemon's receipt, and each process's CPU
time and peak RSS from `os.wait4`.

| Case | Realm copy | Competing doctor |
| --- | --- | --- |
| `clean` | As generated: a clean shutdown whose marker names the copy's SQLite files, so startup trusts the previous deep verification | no |
| `untrusted` | Without `admission-state.json`: no trusted verification, so the deep tier (CAS hashing, event chains) runs too | no |
| `clean+doctor` | Same as `clean` | a doctor starts with the daemon (`--doctor-delay`, default 0 s) |

The report is one JSON object (`realm_shape`, one entry per case with
`spawn_to_discovery_ms`, `startup` receipt, `process_overhead_ms` for
interpreter start and imports outside the receipt, `cpu_seconds`,
`max_rss_bytes`, and the doctor's own measurements) plus a `contention`
section comparing `clean` with `clean+doctor`: start wall inflation, doctor
wall time and CPU, the CPU of both processes together, and the doctor's report.
The script prints the same tables in Markdown and exits non-zero only when a
case could not be measured (no receipt, a daemon that did not stop orderly, a
doctor that produced neither report nor receipt), never because a start or a
doctor is slow: a doctor that spends its whole admission budget is recorded
with its `not_checked` report.

### Local reference run

Two vCPUs (Intel Xeon Platinum 8259CL at 2.5 GHz, EC2), Python 3.12.3,
Linux 7.0, the default shape above and the installed launcher's 600 s
admission budget:

| Case | Spawn to `discovery.json` | Dominant stage (exclusive) | Daemon CPU (user / system) |
| --- | ---: | --- | --- |
| `clean` | 440.38 s | `timeline_history` 438.94 s (99%) | 440.3 s (159.5 s / 280.8 s) |
| `untrusted` | 459.16 s | `timeline_history` 457.54 s (99%) | 458.1 s (167.2 s / 290.9 s) |
| `clean+doctor` | 600.77 s | `timeline_history` 596.40 s (99%) | 526.5 s (203.3 s / 323.2 s) |

The accepted-history scan is 99% of every start. The deep tier's own stages
take under 0.2 s (`cas_objects` 0.08 s, `timeline_event_chain` 0.07 s);
`snapshot_copy` under 1 s, `sqlite_quick_check` under 0.6 s, and every other
stage under 3 s. About 64% of the daemon's CPU on the alone start is system
time. Peak RSS is 291 MiB.

Competing doctor, started with the daemon and overlapping the whole start:

| Measurement | Value |
| --- | ---: |
| Doctor report | `not_checked`, exit code 1: it spent its whole 600 s budget |
| Doctor wall time (spawn to exit) | 601.62 s |
| Doctor CPU (user / system) | 526.2 s (201.1 s / 325.1 s) |
| Start wall time alone / with doctor | 440.38 s / 600.77 s (+160.39 s) |
| Runtime deferred history verification | yes: the daemon's scan also exceeded the budget, and readiness came through deferred verification |
| CPU together (daemon + doctor) | 1052.7 s, 2.39x the alone start |

The generated realm starts in 440 s here, where the reported realm took 199 s
on an EC2 worker; in the generated realm the start is the accepted-history
scan. The generated history is a model (every receipt beyond the fixed kinds
is a timeline commit, 100 or 101 per timeline, each storing a payload one note
larger than its parent); the reported realm's commit distribution is not part
of #5373. Contending on two vCPUs, neither process finishes the scan within
the 600 s admission budget.

### Receipt lookups since then

The run above predates a change to how the scan finds receipts. It looked each
one up by `txn_id`, which has no index, and every receipt stores a whole
document ahead of its `txn_id`. So each lookup read every receipt in the realm,
seven times per accepted commit. The scan now goes through the receipts once,
notes where each one sits and reads it there.

The same default shape, a `clean` start, both versions in turn on one other
machine with two vCPUs, median of three runs each:

| | Before | After |
| --- | ---: | ---: |
| Spawn to ready | 166.6 s | 11.5 s |
| Daemon CPU (user / system) | 49.8 s / 111.1 s | 10.5 s / 0.6 s |
| Read by the daemon | 965 GB | 1.7 GB |

The machine of the 440 s run was not measured again. What is left is the replay
of every accepted commit.

Numbers to quote come from the hosted workflow: its job summary and the
`cold-start-<run id>-<attempt>` artifact carry the same tables for the
`ubuntu-latest` runner. Measurements bound to one machine are only comparable
with themselves: use the hosted workflow for numbers to quote, and local runs
to compare a change with its parent on the same machine.
