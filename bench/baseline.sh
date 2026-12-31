#!/bin/sh
# Run one family of paired Blood/Go baselines, or all baseline families.
#
# Output rows are TSV:
#   BASELINE<TAB>suite<TAB>benchmark<TAB>unit<TAB>blood<TAB>miekg
# Micro families run Blood's bench functions and the paired Go benchmarks;
# dot/xfr consume BASELINE rows printed by the Go baseline tests.
set -eu

LC_ALL=C
export LC_ALL

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
cd "$repo_dir"

BLOOD=${BLOOD:-blood}
GO=${GO:-go}

work=$(mktemp -d "${TMPDIR:-/tmp}/blood-dns-baseline.XXXXXX") || {
    echo "bench/baseline.sh: mktemp failed" >&2
    exit 1
}
work=$(CDPATH= cd -- "$work" && pwd)
trap 'rm -rf "$work"' EXIT HUP INT TERM

die() {
    printf 'bench/baseline.sh: %s\n' "$*" >&2
    exit 1
}

usage() {
    echo "usage: bench/baseline.sh micro core|wire|private|reject|dane" >&2
    echo "       bench/baseline.sh go dot|xfr" >&2
    echo "       bench/baseline.sh all" >&2
    exit 2
}

CORE_GO_RE='^(BenchmarkPack|BenchmarkPackUncompressed|BenchmarkUnpack|BenchmarkZoneParse|BenchmarkSignEd25519|BenchmarkVerifyEd25519|BenchmarkVerifyECDSAP256|BenchmarkVerifyECDSAP384|BenchmarkVerifyRSA2048)$'

# Run Blood's benchmark command for one -k substring filter.
run_blood_filter() {
    filter=$1
    out=$2
    err="$work/blood.err"
    if ! "$BLOOD" bench bench -k "$filter" --samples 30 --warmup-ms 200 --json > "$out" 2> "$err"; then
        [ ! -s "$err" ] || cat "$err" >&2
        [ ! -s "$out" ] || cat "$out" >&2
        die "blood bench failed for filter '$filter'"
    fi
}

# Put the Blood JSON for a family in $2.  Core uses the old function groups
# because blood bench accepts only one substring filter at a time.
blood_category() {
    category=$1
    json=$2
    case "$category" in
    core)
        : > "$json"
        for filter in bench_pack bench_unpack bench_zone_parse bench_sign_ed25519 bench_verify_; do
            run_blood_filter "$filter" "$work/blood.part.json"
            cat "$work/blood.part.json" >> "$json"
            printf '\n' >> "$json"
        done
        ;;
    wire)
        run_blood_filter bench_wire_ "$json"
        ;;
    private)
        run_blood_filter bench_private_ "$json"
        ;;
    reject)
        run_blood_filter bench_reject_ "$json"
        ;;
    dane)
        run_blood_filter bench_dane_ "$json"
        ;;
    *)
        die "unknown baseline family '$category'"
        ;;
    esac
}

check_tsv() {
    file=$1
    label=$2
    fields=$3
    [ -s "$file" ] || die "no $label benchmarks matched"
    if ! awk -F '\t' -v label="$label" -v fields="$fields" '
        function numeric(s) { return s ~ /^([0-9]+([.][0-9]*)?|[.][0-9]+)([eE][+-]?[0-9]+)?$/ }
        {
            value = $(fields)
            valid = (NF == fields && $1 != "" && value != "" && numeric(value) && value + 0 > 0)
            if (fields == 3) {
                valid = valid && $2 != ""
            }
            if (!valid) {
                printf "bench/baseline.sh: invalid %s result at line %d: %s\n", label, FNR, $0 > "/dev/stderr"
                bad = 1
            }
        }
        END { exit bad }
    ' "$file"; then
        die "invalid benchmark results for $label"
    fi
}

# Emit paired rows once both sides are checked for missing and duplicate slugs.
emit_category() {
    category=$1
    blood_tsv=$2
    go_tsv=$3

    blood_dup=$(cut -f1 "$blood_tsv" | uniq -d)
    [ -z "$blood_dup" ] || die "duplicate Blood benchmark slug(s) for '$category': $blood_dup"
    go_dup=$(cut -f1 "$go_tsv" | uniq -d)
    [ -z "$go_dup" ] || die "duplicate Go benchmark slug(s) for '$category': $go_dup"

    cut -f1 "$blood_tsv" | sort -u > "$work/$category.blood.keys"
    cut -f1 "$go_tsv" | sort -u > "$work/$category.go.keys"

    missing_go=$(comm -23 "$work/$category.blood.keys" "$work/$category.go.keys")
    if [ -n "$missing_go" ]; then
        die "missing Go benchmark pair(s) for '$category': $(printf '%s' "$missing_go" | tr '\n' ' ')"
    fi
    missing_blood=$(comm -13 "$work/$category.blood.keys" "$work/$category.go.keys")
    if [ -n "$missing_blood" ]; then
        die "missing Blood benchmark pair(s) for '$category': $(printf '%s' "$missing_blood" | tr '\n' ' ')"
    fi

    awk -F '\t' -v OFS='\t' -v category="$category" '
        NR == FNR {
            name[$1] = $2
            blood[$1] = $3
            next
        }
        {
            if (!($1 in blood)) {
                printf "bench/baseline.sh: missing Blood result for %s/%s\n", category, $1 > "/dev/stderr"
                bad = 1
                next
            }
            print "BASELINE", category, name[$1], "ns/op", blood[$1], $2
        }
        END { exit bad }
    ' "$blood_tsv" "$go_tsv"
}

parse_go_samples() {
    out=$1
    raw=$2
    tsv=$3
    sorted_raw="$raw.sorted"
    medians="$raw.medians"
    if ! LC_ALL=C awk '
        function numeric(s) {
            return s ~ /^([0-9]+([.][0-9]*)?|[.][0-9]+)([eE][+-]?[0-9]+)?$/
        }
        $1 ~ /^Benchmark/ {
            raw_name = $1
            sub(/-[0-9]+$/, "", raw_name)
            name = raw_name
            sub(/^Benchmark/, "", name)
            slug = tolower(name)
            gsub(/_/, "", slug)
            value = ""
            ns_count = 0
            for (i = 2; i <= NF; i++) {
                if ($i == "ns/op") {
                    value = $(i - 1)
                    ns_count++
                }
            }
            if (slug == "" || value == "" || ns_count != 1 || !numeric(value) || value + 0 <= 0) {
                print "bench/baseline.sh: cannot parse Go benchmark line: " $0 > "/dev/stderr"
                bad = 1
                next
            }
            if ((slug in raw_for_slug) && raw_for_slug[slug] != raw_name) {
                print "bench/baseline.sh: Go benchmarks " raw_for_slug[slug] " and " raw_name " normalize to the same slug: " slug > "/dev/stderr"
                bad = 1
                next
            }
            raw_for_slug[slug] = raw_name
            print slug "\t" value
        }
        END { exit bad }
    ' "$out" > "$raw"; then
        die "cannot parse Go benchmark output"
    fi

    sort -k1,1 -k2,2n "$raw" > "$sorted_raw" ||
        die "cannot sort Go benchmark samples"

    if ! awk -F '\t' '
        {
            key = $1
            if (!(key in n)) {
                order[++keys] = key
            }
            n[key]++
            value[key, n[key]] = $2
        }
        END {
            for (i = 1; i <= keys; i++) {
                key = order[i]
                count = n[key]
                if (count != 3) {
                    printf "bench/baseline.sh: Go benchmark %s has %d ns/op sample(s), expected exactly 3\n", key, count > "/dev/stderr"
                    bad = 1
                    continue
                }
                printf "%s\t%s\n", key, value[key, 2]
            }
            exit bad
        }
    ' "$sorted_raw" > "$medians"; then
        die "Go benchmarks did not produce exactly 3 ns/op samples each"
    fi

    sort -k1,1 "$medians" > "$tsv" ||
        die "cannot sort Go benchmark medians"
}

run_micro() {
    category=$1
    case "$category" in
    core) go_re=$CORE_GO_RE ;;
    wire) go_re='^BenchmarkWire' ;;
    private) go_re='^BenchmarkPrivate' ;;
    reject) go_re='^BenchmarkReject' ;;
    dane) go_re='^BenchmarkDane' ;;
    *) die "unknown micro baseline family '$category'" ;;
    esac

    json="$work/$category.blood.json"
    blood_category "$category" "$json"
    if ! sed 's/},{"name"/}\
{"name"/g' "$json" > "$work/$category.split.json"; then
        die "cannot split Blood JSON for '$category'"
    fi
    if ! sed -n 's/.*"name":"\([^"]*\)".*"median_ns_per_iter":\([0-9][0-9.eE+-]*\).*/\1 \2/p' "$work/$category.split.json" > "$work/$category.blood.parsed"; then
        die "cannot parse Blood JSON for '$category'"
    fi
    if ! LC_ALL=C awk -v category="$category" '
        {
            name = $1
            sub(/^.*\./, "", name)
            sub(/^bench_/, "", name)
            display = name
            prefix = category "_"
            if (category != "core" && index(display, prefix) == 1) {
                display = substr(display, length(prefix) + 1)
            }
            slug = tolower(name)
            gsub(/_/, "", slug)
            if (slug == "" || display == "") {
                print "bench/baseline.sh: empty Blood benchmark name from " $1 > "/dev/stderr"
                bad = 1
                next
            }
            print slug "\t" display "\t" $2
        }
        END { exit bad }
    ' "$work/$category.blood.parsed" > "$work/$category.blood.unsorted"; then
        die "cannot normalize Blood benchmarks for '$category'"
    fi
    sort -k1,1 "$work/$category.blood.unsorted" > "$work/$category.blood.tsv" ||
        die "cannot sort Blood benchmark results for '$category'"
    check_tsv "$work/$category.blood.tsv" "$category Blood" 3

    go_out="$work/$category.go.out"
    go_err="$work/$category.go.err"
    if ! (cd interop && "$GO" test -count=3 -run '^$' -bench "$go_re" -benchtime=200ms -benchmem .) > "$go_out" 2> "$go_err"; then
        [ ! -s "$go_err" ] || cat "$go_err" >&2
        [ ! -s "$go_out" ] || cat "$go_out" >&2
        die "go test benchmarks failed for '$category'"
    fi
    parse_go_samples "$go_out" "$work/$category.go.raw" "$work/$category.go.tsv"
    check_tsv "$work/$category.go.tsv" "$category Go" 2

    emit_category "$category" "$work/$category.blood.tsv" "$work/$category.go.tsv"
}

run_go_baseline() {
    kind=$1
    case "$kind" in
    dot) test_name=TestBaselineDot ;;
    xfr) test_name=TestBaselineXfr ;;
    *) die "unknown Go baseline '$kind'" ;;
    esac

    out="$work/$kind.baseline.out"
    if ! (cd interop && DNS_BASELINE=1 "$GO" test -timeout=300s -count=1 -v -run "^$test_name\$" .) > "$out" 2>&1; then
        cat "$out" >&2
        die "Go baseline test $test_name failed"
    fi

    if ! awk -F '\t' -v want="$kind" -v source="$out" '
        function numeric(s) { return s ~ /^([0-9]+([.][0-9]*)?|[.][0-9]+)([eE][+-]?[0-9]+)?$/ }
        /^BASELINE/ {
            if (substr($0, 1, 9) != "BASELINE\t") {
                print "bench/baseline.sh: malformed BASELINE line: " $0 > "/dev/stderr"
                bad = 1
                next
            }
            if (NF != 6 || $2 != want || $3 == "" || $4 == "" || $5 == "" || $6 == "" ||
                !numeric($5) || !numeric($6) || $5 + 0 <= 0 || $6 + 0 <= 0) {
                print "bench/baseline.sh: invalid BASELINE row: " $0 > "/dev/stderr"
                bad = 1
                next
            }
            key = $2 SUBSEP $3
            if (seen[key]++) {
                print "bench/baseline.sh: duplicate BASELINE row: " $2 "/" $3 > "/dev/stderr"
                bad = 1
                next
            }
            print
            found = 1
        }
        END {
            if (bad) exit 1
            if (!found) {
                print "bench/baseline.sh: no BASELINE rows in " source > "/dev/stderr"
                exit 1
            }
        }
    ' "$out"; then
        die "invalid Go baseline output for '$kind'"
    fi
}

check_fixtures() {
    if ! "$BLOOD" test bench > "$work/blood-tests.out" 2>&1; then
        cat "$work/blood-tests.out" >&2
        die "Blood bench fixture tests failed"
    fi
    if ! (cd interop && "$GO" test -count=1 -run '^TestBench' .) > "$work/go-tests.out" 2>&1; then
        cat "$work/go-tests.out" >&2
        die "Go bench fixture tests failed"
    fi
}

run_all() {
    if ! "$BLOOD" build oracle.main -o interop/oracle > "$work/build.out" 2> "$work/build.err"; then
        [ ! -s "$work/build.err" ] || cat "$work/build.err" >&2
        [ ! -s "$work/build.out" ] || cat "$work/build.out" >&2
        die "blood build oracle failed"
    fi
    check_fixtures
    run_micro core
    run_micro wire
    run_micro private
    run_micro reject
    run_micro dane
    run_go_baseline dot
    run_go_baseline xfr
}

[ "$#" -ge 1 ] || usage
case "$1" in
micro)
    [ "$#" -eq 2 ] || usage
    run_micro "$2"
    ;;
go)
    [ "$#" -eq 2 ] || usage
    run_go_baseline "$2"
    ;;
all)
    [ "$#" -eq 1 ] || usage
    run_all
    ;;
*)
    usage
    ;;
esac
