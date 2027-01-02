---
id: net-pipeline-next-ignores-buffered-handoff-frames
severity: P1
property_id: tcp-framing-and-pipeline-model
status: open
engine: blood-tape-pbt
seed: "0"
reproducible: verified
commit: 4ef3281
discovered: 2027-01-02
---

# `Pipeline.next` ignores complete frames already buffered in `p.buf` on `Conn` handoff

## Summary
In `v0.5.1` (`4ef3281`), `Pipeline.new` copies unread bytes from `conn.rx[conn.rx_pos..conn.rx.len()]` into `p.buf`, but `Pipeline.next` and `Pipeline.read` always call `std.sys.Net.recv_upto` before draining complete frames via `p.take_frame`. When a complete DNS frame was already coalesced into `conn.rx` during a prior `Conn.read_msg` call and the peer sends no further bytes, `Pipeline.next` stalls until deadline and fails with `ConnError.Timeout` (or, by code inspection of `pkg/net/pipeline.blood:503-525`, fails with `ConnError.UnexpectedEof` if the peer closes) instead of delivering the buffered reply.

## Violated Property
- **Property**: `tcp-framing-and-pipeline-model` — `Conn` cursor-indexed TCP `rx` framing and `Pipeline.new(move conn, max)` handoff preserve every unread buffered frame losslessly and deliver matching frames in order without stalling or losing already-received bytes.
- **Type**: Safety & Liveness

## Minimal Counterexample
Sequence on `std.sim` TCP loopback (`pkg/net/net_property_tests.blood`, Property 1, `trial=2` on `seed=0`):
```text
1. Server sends all frames coalesced in a single write (frames 0..n, containing frame k..n-1 after the handoff point).
2. Client calls conn.read_msg() for frames 0..handoff_k (leaving complete unread frame(s) in conn.rx[conn.rx_pos..conn.rx.len()]).
3. Client calls let p = Pipeline.new(move conn, n)? (p.buf now contains the complete unread frame(s) from conn.rx).
4. Client calls p.send(queries[i], np_in(60000))? for i in handoff_k..n.
5. Client calls p.next(np_in(60000)) -> returns .Some(PipelineEvent { ticket: 0, outcome: .Conn(ConnError.Timeout) }) after 60s virtual time despite p.buf holding the complete matching frame.
```
Replay token (original failing draw from `seed=0`, `trial=2`):
```text
bt1_111_dns.property: Conn cursor-indexed TCP rx framing handles arbitrary chunk splits coalescing and Pipeline handoff_0_9_0_1_4_3_2_1_0_3_6_1_2_183_3_1_3_5_2_92_10_3_5_2_160_15_4_3_2_1_2_151_5_0_1_3_3_3_1_3_1_0_2_200_0_4_7_7_2_1_2_485_6_7_1_0_1_1_0_2_371_21_0_4_2_4
```

## Active Fault Conditions
- `None (deterministic std.sim TCP stream coalescing; no drops/resets/EAGAIN)`

## Exact Reproduction Command
```bash
blood test --replay 'bt1_111_dns.property: Conn cursor-indexed TCP rx framing handles arbitrary chunk splits coalescing and Pipeline handoff_0_9_0_1_4_3_2_1_0_3_6_1_2_183_3_1_3_5_2_92_10_3_5_2_160_15_4_3_2_1_2_151_5_0_1_3_3_3_1_3_1_0_2_200_0_4_7_7_2_1_2_485_6_7_1_0_1_1_0_2_371_21_0_4_2_4' --engine vm
```
(Or: `blood test pkg/net/net_property_tests.blood -k 'Conn cursor' --shrink-probes 0`)

## Observed vs Expected
- **Expected**: `Pipeline.next` drains complete frames already sitting in `p.buf` (copied by `Pipeline.new` from `conn.rx[conn.rx_pos..]`) before blocking on `recv_upto` or failing with `UnexpectedEof` on `count == 0`, matching `Conn.read_tcp_frame` (`pkg/net/conn.blood:307-340`).
- **Observed**: On `trial=2`, `p.next(np_in(60000))` waits until the 60s virtual deadline and returns `ConnError.Timeout` (`idx=0`), while `trial=0` and `trial=1` (where at least 1 byte remained in flight on the socket so `recv_upto` returned `count > 0`) pass.

## Suspected Root Cause (No Fix Applied)
- `pkg/net/pipeline.blood:113-123` — `Pipeline.new` copies unread bytes from `conn.rx[conn.rx_pos..conn.rx.len()]` into `p.buf` (added in `4ef3281`).
- `pkg/net/pipeline.blood:291-302` — `Pipeline.next` calls `p.read(earliest_of(until, p.wake))` whenever `p.due` is empty and `p.pending.len() > 0`, without first draining complete frames in `p.buf` via `p.take_frame`.
- `pkg/net/pipeline.blood:503-525` — `Pipeline.read` calls `std.sys.Net.recv_upto(p.conn.fd, mut p.buf, 65537)` before `while p.take_frame(read_at) {}`. When no new bytes arrive on the socket:
  - `WouldBlock` waits until `wake`/`until` and fails `.Conn(.Timeout)` (or returns `.None`).
  - `count == 0` (peer EOF) returns `.Some(.Conn(.UnexpectedEof))` because `p.buf.len() > 0`, discarding already-received complete frames.
- Zero SUT edits made (report-only falsification).

## Suggested Verification Gate Once Fixed
- `blood test pkg/net/net_property_tests.blood` passes both property tests with zero failures.
- `blood test pkg/net/net_property_tests.blood --fuzz 200` passes cleanly (including both partial-frame and complete-frame `Conn.rx` handoffs into `Pipeline.new`).
- Consider adding a unit test in `pkg/net/pipeline_tests.blood` for a coalesced complete frame handed off from `Conn` with (a) socket kept open and (b) peer calling `shutdown_write`.
