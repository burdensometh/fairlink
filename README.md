# Fairlink

Fairlink receives v1 UDP datagrams on a numeric loopback address, classifies each datagram, and forwards it to a separate loopback socket under configured rate and queue limits. It uses the Go standard library. The independent receiver records what arrived, including sequence, size, payload fingerprint, and time.

## Build and run

Requires Go 1.23 or newer on Linux. The demo also uses Python 3.

```sh
make build
make test
make bench
make demo OUT=var/demo
```

Use a fresh output directory for each demo. The demo starts two processes for the live path, injects the committed v1 datagrams, pauses dispatch while queues fill, changes the classifier and rate, then resumes sending. It repeats the exercise with a manual clock and a new real receiver. Each run saves the send history, receive report, captured frames, and comparison to its own directory.

To start the native processes individually, use three shell sessions.

```sh
bin/fairlink-probe -listen 127.0.0.1:31321 -expect 12 -timeout 20s
bin/fairlink serve -config configs/v1.json -ingress 127.0.0.1:31320 \
  -egress 127.0.0.1:31321 -http 127.0.0.1:31322
bin/fairlink inject -to 127.0.0.1:31320 -frames fixtures/traffic-v1.hex -spacing 250ms
```

Port zero selects an ephemeral listener port. Both commands support `-ready-file`. Set `-expect` to zero for a duration-based probe. Pass `-frames output.hex` to the probe to retain a capture in v1 wire-fixture form. The process names use numeric loopback literals, including bracketed IPv6. A graceful service shutdown closes admission and waits up to `-drain-timeout` for the existing backlog. A paused service can finish with queued packets and a nonzero exit.

## Data path

| Package | Production entry points |
| --- | --- |
| `classify` | `Compile`, `Table.Lookup`, `Table.Explain` |
| `queues` | `Store.Enqueue`, `Peek`, `Retry`, `Finish` |
| `pacer` | `TokenLedger.Check`, `Reserve`, `Settle`, `Pause`, `Resume` |
| `scheduler` | `Scheduler.Choose` and `Settle` |
| `link` | `UDPReader.Read`, `UDPWriter.Send`, `Capture` |
| `control` | `OpenService`, `Engine.Admit`, `Run`, `Step`, `Reload`, `Snapshot` |

Ingress validates the wire header before classification. Rules match in file order and may test a flow prefix, a mark, or both. The first matching rule wins, with the default class used when no rule matches. Each queued packet holds its admission generation, class, group, priority, and queue ID.

The queue enforces packet and byte limits at both class and root scope. Drop-tail rejects the arrival. Drop-head evaluates the entire eviction first and can evict only from the arriving class. Bounded backpressure waits in the service ingress loop. Waiting admissions classify again if a configuration changes before they join a queue. UDP producers can independently lose traffic upstream of Fairlink, for example if the OS receive buffer fills during the wait.

The scheduler visits each regular class with its configured DRR quantum in bytes. An empty queue releases its unused deficit. Control traffic uses a separate DRR lane with a bounded run of control bytes when regular traffic is eligible. A head that earns its turn can wait for a shared root bucket without losing the turn to smaller frames. A group-scoped wait lets unrelated groups progress. Per-class pacing and retries also affect eligibility.

The pacer reserves wire-frame bytes at the root, group, and class. Only full UDP writes commit the debit. A known zero-byte temporary send failure releases the debit and keeps the head available for retry after its configured delay. Terminal outcomes remove the head. A successful send records a local socket write. The independent probe additionally confirms arrival.

The rate ledger holds fractional bytes between scheduling passes. A bucket can use its `burst_bytes` credit and, when configured, borrow up to `debt_bytes`. Its maximum instantaneous allowance is the credit plus the unused authorized debt. Positive credit is bounded by its burst even after long wall-clock gaps. Pausing freezes token accrual and resuming rebases the clock. The engine serializes admission, dispatch settlement, and configuration commits. The actual UDP write uses a bounded write deadline while dispatch owns that transaction.

## Runtime control

Use the numeric HTTP address printed by the service. Mutations require `X-Fairlink-Control: 1`. A configuration generation returned in `ETag` can guard a reload through `If-Match`.

| Request | Result |
| --- | --- |
| `GET /healthz` | Whether admission is open |
| `GET /v1/status` | Generation, depths, per-class counters and byte shares, bucket balances, and round counters |
| `GET /v1/events?after=0&limit=100` | Bounded event history in cursor order |
| `GET /v1/config` | Active v1 rules, limits and rates |
| `GET /v1/classify?flow=voice-1&mark=10` | Rule trace and classification generation for this input |
| `PUT /v1/config` | Validate and activate a complete v1 configuration |
| `POST /v1/pause`, `POST /v1/resume` | Suspend and resume scheduling |

```sh
curl -fsS http://127.0.0.1:31322/v1/config
curl -fsS -X POST -H 'X-Fairlink-Control: 1' http://127.0.0.1:31322/v1/pause
curl -fsS -X PUT -H 'X-Fairlink-Control: 1' -H 'If-Match: "1"' \
  -H 'Content-Type: application/json' --data-binary @configs/v1-slower.json \
  http://127.0.0.1:31322/v1/config
curl -fsS -X POST -H 'X-Fairlink-Control: 1' http://127.0.0.1:31322/v1/resume
```

Reload is atomic. Existing packets remain in their original class and carry their original rule generation. Rates and scheduler settings apply at the switch, subject to existing balances. New buckets begin empty on reload, and retained buckets keep credit subject to the new capacity. Removing a class with queued data, changing its group or priority, and setting limits below existing depth all fail with a conflict. New traffic may join a different class after a rule change, so both classes can have packets from the same flow and per-flow order can cross the class boundary. FIFO is scoped to each class queue.

Snapshot receive and loss counters describe datagrams handled by Fairlink. Malformed inputs have separate counters, with byte counts capped at the receive buffer for oversized inputs. Probe forward gaps count jumps observed at arrival. Duplicate detection is exact within its 128-sequence window. Per-class lifetime byte share uses all sent bytes as its denominator, including bytes from classes subsequently removed. Reload preserves the global counters and moves removed class counters to a retired aggregate.

## Persistent v1 formats

- **QoS JSON.** `configs/v1.json` and `configs/v1-slower.json` exercise ordered selectors, a default, queue policy, root/group/class budgets, priority, quanta, and retry timings. `fairlink config -file INPUT -write OUTPUT` validates, canonicalizes and atomically replaces a file. A running service applies reloads to memory.
- **Wire datagram.** The 16-byte header starts with ASCII `FLNK`, followed by a version byte of 1, flow-name length, mark, a zero reserved byte, and an unsigned 64-bit network-order sequence. The flow name and payload follow consecutively. The frame is the UDP payload. Its total size determines pacing and queue byte accounting.
- **Wire fixture.** The first line of `fixtures/*.hex` is `fairlink-frames-v1`. Each subsequent data line is one complete frame in hex. The committed fixture files can be regenerated from the adjacent v1 traffic plans or written by an independent receive probe.
- **Measurement JSON.** `fairlink checkpoint` saves consistent status as version 2; two checkpoints for the same run can be read back to compute a measurement window. A checkpoint is a historical count and observation of queue depths. Live packet and retry state is in memory.
- **Run instance identity.** Every service process mints a random `instance` identifier when it starts. Version 2 checkpoints carry it, alongside an `instance_id` field in each raw status snapshot. The identity is constant for the life of the process, so restarting the service yields a different value. A window between two checkpoints whose instances are known to differ is refused outright: even when event cursors advance and every counter moves in the expected direction, the readings come from two restarted processes and cannot be stitched into one throughput window.
- **Legacy version 1 checkpoints.** Old files have no instance field and remain readable. Pairing two identity-unknown checkpoints (or a legacy checkpoint with a version 2 one) requires an explicit `-group LABEL` matching the shared run label; the arithmetic is the same window calculation as before, but the result reports `"identity_confirmed": false` plus an `identity_note` explaining the uncertainty. `fairlink checkpoint -convert OLD.json -write NEW.json` upgrades a legacy file to version 2 after its conservation audit passes. The converted record still has an empty instance, because the original process identity cannot be reconstructed. The source is fully validated first and replacement is atomic, so a failed or interrupted conversion leaves the original file untouched.

```sh
bin/fairlink fixture -plan fixtures/traffic-plan-v1.json -write /tmp/fairlink-traffic.hex
bin/fairlink fixture -frames /tmp/fairlink-traffic.hex
bin/fairlink preview -config configs/v1-slower.json -previous configs/v1.json \
  -frames fixtures/change-v1.hex
bin/fairlink verify -history var/demo/live/history.json -probe var/demo/live/probe.json
bin/fairlink checkpoint -status var/demo/live/status.json -run live-demo \
  -write var/demo/live/after-v2.json
bin/fairlink checkpoint -before var/demo/live/before-v2.json \
  -after var/demo/live/after-v2.json
bin/fairlink checkpoint -convert var/legacy/before-v1.json \
  -write var/legacy/before-v2.json
bin/fairlink checkpoint -before var/legacy/before-v2.json \
  -after var/demo/live/after-v2.json -group live-demo
```

The deterministic replay supports `admit`, `advance`, `pump`, `drain`, `pause`, `resume`, and `reload`. `pump` dispatches at the current instant until held or paced. `drain` advances to future scheduler wake times within a work and virtual-time limit. The replay's model timestamps follow the manual clock. The separate receiver timestamps remain wall time.

## Fault and benchmark boundaries

`Engine` accepts a replaceable clock and sender and exposes synchronous boundaries before taking a selected head, after reserving its rate debit, after observing sender feedback, and before committing a validated reload. Callbacks run under the engine lock. User-facing commands use the real UDP adapter. The benchmark suite exercises 16, 64, and 256 loaded classes, short frame encoding and decoding, and a 256-class empty scan.
