.PHONY: test interop check fuzz property-fuzz bench bench-ecdsa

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

# Longer runs of the Tape property tests in property_tests.blood
# (PROP_FUZZ_N candidates per property, 100 by default). For one
# property, pass -k to blood test directly:
#   blood test property_tests.blood -k 'pack/unpack' --fuzz 100
property-fuzz:
	blood test property_tests.blood --fuzz $${PROP_FUZZ_N:-100}

# Benchmarks, reported and never gated: Blood's (bench/bench.blood),
# then miekg v1.1.57's on the same inputs (interop/bench_test.go).
bench:
	blood bench bench
	cd interop && go test -count=1 -run '^$$' -bench . -benchmem .

# The gated benchmarks: ECDSA P-256 and P-384 verify must each take at
# most 0.90 of miekg's time on the same input (ECDSA_GATE_RATIO), medians
# of ECDSA_GATE_ROUNDS (3) runs of each in turn. Not part of make check:
# a busy machine can fail it.
bench-ecdsa:
	bench/ecdsa_gate.sh
