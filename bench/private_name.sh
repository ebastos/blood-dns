#!/bin/sh
# Opt-in comparison of PrivateRegistry.code_for_name lookup against miekg.
# Uses the existing benchmarks, PRIVATE_NAME_ROUNDS (default 5) interleaved
# Blood/Go rounds, 50 Blood samples with 500 ms warmup, Go -benchtime=500ms.
# Reports raw rounds, medians, percent lower and flags Blood/miekg > 0.85.
# Not part of make check, bench-all or make bench-report.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$script_dir/.."
LC_ALL=C; export LC_ALL
BLOOD=${BLOOD:-blood}
GO=${GO:-go}
rounds=${PRIVATE_NAME_ROUNDS-5}
labels='lookup_name_1 lookup_name_10 lookup_name_100 lookup_name_255'
die() { printf 'bench/private_name.sh: %s\n' "$*" >&2; exit 1; }
case "$rounds" in ''|*[!0-9]*) die "PRIVATE_NAME_ROUNDS must be a positive integer (got '$rounds')" ;; esac
[ "$rounds" -gt 0 ] || die "PRIVATE_NAME_ROUNDS must be a positive integer (got '$rounds')"
work=$(mktemp -d "${TMPDIR:-/tmp}/blood-dns-private-name.XXXXXX") || die "mktemp failed"
trap 'rm -rf "$work"' EXIT HUP INT TERM
validate() { # kind input output
    if ! awk -v kind="$1" -v expected="$labels" '
        function num(s) { return s ~ /^([0-9]+([.][0-9]*)?|[.][0-9]+)([eE][+-]?[0-9]+)?$/ }
        function add(l, v) {
            if (!(l in want) || !num(v) || v + 0 <= 0 || seen[l]++) {
                printf "bench/private_name.sh: bad %s benchmark %s: %s\n", kind, l, v > "/dev/stderr"; bad = 1; return
            }
            print l "\t" v
        }
        BEGIN { split(expected, a, " "); for (i in a) want[a[i]] = 1 }
        kind == "blood" && match($0, /"name":"[^"]*"/) {
            name = substr($0, RSTART + 8, RLENGTH - 9); sub(/^.*\./, "", name); sub(/^bench_private_/, "", name)
            v = ""; if (match($0, /"median_ns_per_iter":[0-9][0-9.eE+-]*/)) { v = substr($0, RSTART, RLENGTH); sub(/^"median_ns_per_iter":/, "", v) }
            add(name, v); next
        }
        kind == "go" && $1 ~ /^Benchmark/ {
            name = $1; sub(/-[0-9]+$/, "", name); sub(/^BenchmarkPrivateLookupName/, "", name)
            v = ""; n = 0; for (i = 2; i <= NF; i++) if ($i == "ns/op") { v = $(i - 1); n++ }
            if (n != 1) { printf "bench/private_name.sh: bad Go result: %s\n", $0 > "/dev/stderr"; bad = 1; next }
            add("lookup_name_" name, v); next
        }
        END {
            missing = ""; for (l in want) if (!(l in seen)) missing = missing " " l
            if (missing != "") { printf "bench/private_name.sh: missing %s benchmark(s):%s\n", kind, missing > "/dev/stderr"; bad = 1 }
            exit bad
        }
    ' "$2" > "$3"; then die "invalid $1 benchmark results"; fi
}
median() {
    sort -n "$1" > "$1.sorted" || return 1
    awk '{ v[NR] = $1 + 0 } END { if (!NR) exit 1; printf "%.12g\n", NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2 }' "$1.sorted"
}
printf 'private name lookup: %s interleaved rounds, Blood 50 samples + 500 ms warmup, Go -benchtime=500ms\n' "$rounds"
round=1
while [ "$round" -le "$rounds" ]; do
    if ! "$BLOOD" bench bench -k bench_private_lookup_name_ --samples 50 --warmup-ms 500 --json > "$work/blood.json" 2> "$work/blood.err"; then
        [ ! -s "$work/blood.err" ] || cat "$work/blood.err" >&2; [ ! -s "$work/blood.json" ] || cat "$work/blood.json" >&2; die "Blood benchmark failed"
    fi
    sed 's/},{"name"/}\
{"name"/g' "$work/blood.json" > "$work/blood.split" || die "cannot split Blood JSON"
    validate blood "$work/blood.split" "$work/blood.tsv"
    if ! (cd interop && "$GO" test -count=1 -run '^$' -bench '^BenchmarkPrivateLookupName(1|10|100|255)$' -benchtime=500ms .) > "$work/go.out" 2> "$work/go.err"; then
        [ ! -s "$work/go.err" ] || cat "$work/go.err" >&2; [ ! -s "$work/go.out" ] || cat "$work/go.out" >&2; die "Go benchmark failed"
    fi
    validate go "$work/go.out" "$work/go.tsv"
    for l in $labels; do
        bv=$(awk -F '\t' -v k="$l" '$1 == k { print $2 }' "$work/blood.tsv")
        gv=$(awk -F '\t' -v k="$l" '$1 == k { print $2 }' "$work/go.tsv")
        printf 'round %s %s: Blood %s ns/op, miekg %s ns/op\n' "$round" "$l" "$bv" "$gv"
        printf '%s\n' "$bv" >> "$work/blood_$l"; printf '%s\n' "$gv" >> "$work/go_$l"
    done
    round=$((round + 1))
done
printf '\nprivate name lookup medians (ratio = Blood / miekg, limit 0.85):\n'
status=0
for l in $labels; do
    b=$(median "$work/blood_$l") || die "cannot compute Blood median"
    g=$(median "$work/go_$l") || die "cannot compute miekg median"
    awk -v l="$l" -v b="$b" -v g="$g" 'BEGIN { r = b / g; printf "%s: Blood median %.3f ns/op, miekg median %.3f ns/op, %.2f%% lower, ratio %.3f %s\n", l, b, g, (g - b) / g * 100, r, (r > 0.85 ? "FLAG (> 0.85)" : "ok (<= 0.85)"); if (r > 0.85) exit 1 }' || status=1
done
[ "$status" -eq 0 ] || die "ratio > 0.85 for at least one cardinality"
printf 'private name lookup: all cardinalities have ratio <= 0.85\n'
