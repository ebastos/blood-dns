#!/bin/sh
# ECDSA P-256 verify, Blood against miekg on the same input (bench.blood's
# ECDSA_KEY and ECDSA_SIG): fails unless Blood's time is at most
# ECDSA_GATE_RATIO (0.90 by default, 10 percent faster) of miekg's. The
# two run in turn ECDSA_GATE_ROUNDS times (3) and the medians are
# compared, Blood's after a warm-up as long as Go's own, since a short
# run is timed while the CPU is still speeding up. `make bench-ecdsa`.
set -eu
cd "$(dirname "$0")/.."
rounds=${ECDSA_GATE_ROUNDS:-3}
ratio=${ECDSA_GATE_RATIO:-0.90}
blood_ns=""
go_ns=""
i=0
while [ "$i" -lt "$rounds" ]; do
    b=$(blood bench bench -k bench_verify_ecdsa_p256 --warmup-ms 1500 --samples 60 --json |
        sed -n 's/.*"median_ns_per_iter":\([0-9.]*\).*/\1/p')
    g=$(cd interop && go test -count=1 -run '^$' -bench '^BenchmarkVerifyECDSAP256$' . |
        awk '/^BenchmarkVerifyECDSAP256/ { print $3 }')
    [ -n "$b" ] && [ -n "$g" ] || { echo "ecdsa gate: no measurement" >&2; exit 2; }
    echo "round $((i + 1)): blood $b ns, miekg $g ns"
    blood_ns="$blood_ns $b"
    go_ns="$go_ns $g"
    i=$((i + 1))
done
median() { printf '%s\n' $1 | sort -n | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] }'; }
b=$(median "$blood_ns")
g=$(median "$go_ns")
awk -v b="$b" -v g="$g" -v r="$ratio" 'BEGIN {
    printf "ecdsa p256 verify: blood %.0f ns, miekg %.0f ns, ratio %.3f (limit %.2f)\n", b, g, b / g, r
    if (b > g * r) { print "FAIL: not fast enough"; exit 1 }
    print "ok"
}'
