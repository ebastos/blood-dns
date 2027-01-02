---
id: private-replace-resurrects-stale-name-on-rebuild
severity: P1
property_id: private-registry-model
status: fixed
engine: blood-tape-pbt
seed: "14"
reproducible: verified
commit: 4ef3281
discovered: 2027-01-02
---

# `PrivateRegistry.add` (`.Replace`) resurrects the replaced mnemonic when `private_name_insert` rebuilds the index

## Summary
When replacing an existing code with a different mnemonic under `PrivateDuplicate.Replace`, `private_insert` removes `old.name` from `slots` before calling `private_name_insert`, while leaving `code -> old.name` inside `reg.entries`. If `private_name_insert` triggers `private_index_rebuild` (via the tombstone-ratio or stale-`names` threshold), the rebuild iterates `reg.entries` and resurrects `old.name` into `slots`/`names` alongside the new mnemonic, permanently poisoning `code_for_name`, blocking reuse of `old.name`, and inflating `reg.live` above `reg.len()`.

## Violated Property
- **Property**: `private-registry-model` — `PrivateRegistry` stateful model holds across short-slot, long-tag, tombstone, and rehash churn (`pkg/dns/private_property_tests.blood`).
- **Type**: Safety

## Minimal Counterexample
Seven-operation minimal sequence against `PrivateRegistry.new(.Replace)`:

```text
1. reg.add(65280, codec("AAA"))   -> Ok(true)   // cap=8, live=1, used=1
2. reg.add(65281, codec("BBB"))   -> Ok(true)   // cap=8, live=2, used=2
3. reg.remove(65281)              -> true       // cap=8, live=1, used=2, tombs=1
4. reg.add(65281, codec("CCC"))   -> Ok(true)   // cap=8, live=2, used=3, tombs=1
5. reg.remove(65281)              -> true       // cap=8, live=1, used=3, tombs=2
6. reg.add(65281, codec("DDD"))   -> Ok(true)   // cap=8, live=2, used=4, tombs=2
7. reg.add(65280, codec("ZZZ"))   -> Ok(true)
   // private_name_remove("AAA") sets live=1, used=4, tombs=3.
   // private_name_insert("ZZZ") checks (used - live) * 2 = 6 > cap - used = 4,
   // calls private_index_rebuild(reg, 8), which re-indexes stale reg.entries[65280] = "AAA".
   // Result: len=2, live=3, used=3, cap=8;
   //   code_for_name("AAA") == Some(65280)   (expected: None)
   //   code_for_name("ZZZ") == Some(65280)
8. reg.add(65282, codec("AAA"))   -> Err(InvalidRecord)  (expected: Ok(true))
9. reg.remove(65280)              -> true
   // Result: len=1, live=2;
   //   code_for_name("AAA") == Some(65280)   (expected: None; orphaned forever)
   //   code_for_name("ZZZ") == None
10. reg.remove(65280)             -> false
    // code_for_name("AAA") STILL returns Some(65280)
```

Original fuzz failure observed at `seed=14`, `step=65`:
```text
ZOMBIE old=Z9 new=s56 code=65316 cap=64->64 live=16->17 used=32->17 model_len=16 names_len=17 step=65
```

## Active Fault Conditions
- None (pure in-memory `std.Tape` stateful PBT).

## Exact Reproduction Command
```bash
blood test 'dns.property: PrivateRegistry stateful model holds across short-slot long-tag tombstone and rehash churn' --seed 14 --engine native
```

(Also fails under VM guided fuzzing: `blood test 'dns.property: PrivateRegistry stateful model holds across short-slot long-tag tombstone and rehash churn' --fuzz 38 --engine vm` and `blood test 'dns.property: PrivateRegistry stateful model holds across short-slot long-tag tombstone and rehash churn' --seeds 14:1 --engine native`.)

## Observed vs Expected
- **Expected**: After `reg.add(code, new_codec)` replaces `old.name` with `new_name` under `.Replace`, `reg.code_for_name(old.name)` returns `.None`, `reg.code_for_name(new_name)` returns `.Some(code)`, `reg.live == reg.len()`, `old.name` can immediately be registered under another code, and removing `code` clears all names pointing to it.
- **Observed**: Both `old.name` and `new_name` resolve to `code`; `reg.live` exceeds `reg.len()` by 1 (`live=3, len=2` in minimal repro; `live=17, len=16` on seed 14); `reg.add(other_code, old.name)` fails `.InvalidRecord`; after `reg.remove(code)`, `old.name` remains orphaned in the name index resolving to the deleted code (`code_for_name("AAA") == Some(65280)` while `remove(65280) == false`).

## Suspected Root Cause (No Fix Applied)
- `pkg/dns/private.blood:461-484` (`private_insert`) — In the `.Replace` branch when `old.name != stored.name`, `private_name_remove(mut reg, old.name)` removes `old.name` from `slots` and decrements `reg.live`, then calls `private_name_insert(mut reg, stored.name.clone(), code)` **before** updating `reg.entries`.
- `pkg/dns/private.blood:239-268` (`private_index_rebuild` and `private_name_insert`) — Both the tombstone-ratio rebuild condition (`(reg.used - reg.live) * 2 > cap - reg.used`) and the stale-`names` rebuild condition (`reg.names.len() > reg.live * 2 + 16`) can fire inside that `private_name_insert` call (and removing `old.name` first makes the tombstone ratio strictly worse, triggering it sooner). `private_index_rebuild` then rebuilds the slot table from `reg.entries`, which still holds `code -> old.name`, re-inserting `old.name` as a zombie entry before `private_index_put` inserts `stored.name` and before `reg.entries.insert(code, move stored)` overwrites the map entry.
- Note for fix (not applied): removing `code` from `reg.entries` before `private_name_insert` (and inserting `move stored` afterward) prevents `private_index_rebuild` from seeing either `old.name` or duplicating `stored.name`. (Moving `reg.entries.insert(code, move stored)` before `private_name_insert` alone would cause `private_index_rebuild` and `private_index_put` to double-insert `stored.name`.)

## Suggested Verification Gate Once Fixed
- `blood test pkg/dns/private_property_tests.blood`
- `blood test pkg/dns/private_property_tests.blood --fuzz 250`
- Regression unit test encoding the 7-operation minimal sequence above (plus a companion test exercising the `reg.names.len() > reg.live * 2 + 16` rebuild trigger during `.Replace`).

## Resolution
- In `pkg/dns/private.blood` (`private_insert`), replaced the `contains` + `get_view` double probe with a single `get_view(code)` (also resolving Urubu `C007` and `blood lint` `map_double_probe`). Kept the zero-overhead same-mnemonic `.Replace` fast path untouched, and on rename (`old.name != stored.name`) removed `code` from both `reg.entries` and the name index (`private_name_remove`) before calling `private_name_insert`, inserting `(code, move stored)` afterward. A rebuild triggered by either the tombstone-ratio or stale-`names` threshold inside `private_name_insert` can no longer resurrect `old.name` or double-insert `stored.name`.
- Added deterministic regression unit tests in `pkg/dns/private_tests.blood` covering both rebuild triggers during `.Replace` rename:
  - `private registry replace rename does not resurrect old name on tombstone rebuild` (7-op minimal counterexample, reuse of `AAA` on `65282`, and `remove(65280)` leaving zero stale names).
  - `private registry replace rename does not resurrect old long name on stale-names rebuild` (long `>6`-byte mnemonics driving `reg.names.len() == 19 > live * 2 + 16` with tombstone ratio below threshold during `.Replace` rename).
- Verified:
  - `blood test 'dns.property: PrivateRegistry stateful model holds across short-slot long-tag tombstone and rehash churn' --seed 14 --engine native` -> failed before (`assertion_failed` in `prp_op_dup_add` at `pkg/dns/private_property_tests.blood:481`), passed after.
  - `blood test pkg/dns/private_tests.blood` -> 12/12 passed.
  - `blood test pkg/dns/private_property_tests.blood --seeds 0:300 --engine native` -> 3/3 passed (300 cases each).
  - `blood test 'dns.property: PrivateRegistry stateful model holds across short-slot long-tag tombstone and rehash churn' --seeds 0:1000 --engine native` -> 1000/1000 passed.
  - `blood test 'dns.property: PrivateRegistry stateful model holds across short-slot long-tag tombstone and rehash churn' --seeds 0:300 --engine vm` -> 300/300 passed.
  - `blood check && blood lint pkg/dns/private.blood pkg/dns/private_tests.blood` -> `ok: check`, `ok: 0 lint findings`.
  - `urubu check --read-only-store --baseline urubu-baseline.json --fail-on warning --format grouped` -> exit 0, 0 warning/blocker findings.
  - Note on `blood test pkg/dns/private_property_tests.blood --fuzz 300`: DANE and codec round-trip properties passed 300/300; `PrivateRegistry` property stopped at guided case 38 (`guided case failed; strict tape could not be confirmed`, `confirmations: 64`) in the top-level test body after both `prp_run_policy` calls returned (`locals`: `seed=0`, `t`, `s_rej`, `s_rep`, before `probe_reg`), consistent with a reachability assertion at `pkg/dns/private_property_tests.blood:595-601` (not modified here due to atomic file ownership).
