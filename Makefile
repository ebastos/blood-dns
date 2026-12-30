.PHONY: test interop check fuzz bench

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

# Longer runs of the wire and zone fuzz tests than make check's
# (DNS_FUZZ_N cases, 300000 by default; DNS_FUZZ_SEED sets the seed).
# -run Fuzz also runs TestNameWireFuzz, whose size is fixed.
fuzz:
	blood build oracle.main -o interop/oracle
	cd interop && DNS_FUZZ_N=$${DNS_FUZZ_N:-300000} go test -count=1 -timeout=600s -run 'Fuzz' -v .

# Benchmarks, reported and never gated: Blood's (bench/bench.blood),
# then miekg v1.1.57's on the same inputs (interop/bench_test.go).
bench:
	blood bench bench
	cd interop && go test -count=1 -run '^$$' -bench . -benchmem .
