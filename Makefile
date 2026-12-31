.PHONY: test interop check urubu integration fuzz property-fuzz bench bench-ecdsa bench-pipeline

test:
	blood test

interop:
	blood build oracle.main -o interop/oracle
	cd interop && go test -count=1 -timeout=120s ./...

check: test interop
	blood check
	blood lint
	mkdir -p bin
	blood build lookup.main -o bin/lookup
	blood build dig.main -o bin/dig

# Urubu 0.6.1 cannot compile historical manifests with source: .Blood.
# Gate current compiler findings against the baseline and compare metadata in Git.
URUBU_BASE ?= HEAD
urubu:
	urubu check --read-only-store --baseline urubu-baseline.json --fail-on warning --format grouped
	urubu review --base "$(URUBU_BASE)" --select H021,H022,H024 --fail-on info

# Live resolver checks against 1.1.1.1 and 8.8.8.8 (tools/dig/checks.txt).
# Not part of make check: needs outbound network.
integration:
	mkdir -p bin
	blood build dig.main -o bin/dig
	bin/dig --check tools/dig/checks.txt

# Longer runs of the wire and zone fuzz tests than make check's
# (DNS_FUZZ_N cases, 300000 by default; DNS_FUZZ_SEED sets the seed).
# -run Fuzz also runs TestNameWireFuzz, whose size is fixed.
fuzz:
	blood build oracle.main -o interop/oracle
	cd interop && DNS_FUZZ_N=$${DNS_FUZZ_N:-300000} go test -count=1 -timeout=600s -run 'Fuzz' -v .

# Longer runs of the Tape property tests in property_tests.blood
# (PROP_FUZZ_N candidates per property, 100 by default). For one
# property, pass -k to blood test directly:
#   blood test pkg/dns/property_tests.blood -k 'pack/unpack' --fuzz 100
property-fuzz:
	blood test pkg/dns/property_tests.blood --fuzz $${PROP_FUZZ_N:-100}

# Benchmarks, reported and never gated: Blood's (bench/bench.blood),
# then miekg v1.1.57's on the same inputs (interop/bench_test.go).
bench:
	blood bench bench
	cd interop && go test -count=1 -run '^$$' -bench . -benchmem .

# Simulated TCP, one window per iteration. Keep the benchmark's exit status.
bench-pipeline:
	@results=$$(blood bench bench-pipeline --warmup-ms 1500 --samples 60) || exit $$?; \
	printf '%s\n' "$$results" | awk 'BEGIN { printf "%-20s %14s %14s\n", "workload", "ns/window", "queries/s" } \
	/^pipeline_bench\.bench_/ { sub(/^pipeline_bench\.bench_/, "", $$1); n = split($$1, a, "_"); \
	printf "%-20s %14.1f %14.0f\n", $$1, $$2, a[n]*1e9/$$2; rows++ } END { if (!rows) exit 1 }'

# The gated benchmarks: ECDSA P-256 and P-384 verify must each take at
# most 0.90 of miekg's time on the same input (ECDSA_GATE_RATIO), medians
# of ECDSA_GATE_ROUNDS (3) runs of each in turn. Not part of make check:
# a busy machine can fail it.
bench-ecdsa:
	bench/ecdsa_gate.sh
