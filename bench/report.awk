# Format BASELINE TSV lines as a pasteable Markdown baseline report.
# Input fields: BASELINE <suite> <benchmark> <unit> <blood> <miekg>.
# Non-BASELINE lines (for example verbose go test output) are ignored.
# Malformed, duplicate, or incomplete baseline rows fail loudly.

function trim(s) {
    sub(/^[[:space:]]+/, "", s)
    sub(/[[:space:]]+$/, "", s)
    return s
}

function numeric(s) {
    return s ~ /^([0-9]+([.][0-9]*)?|[.][0-9]+)([eE][+-]?[0-9]+)?$/
}

function format_value(s,    out) {
    out = sprintf("%.3f", s + 0)
    sub(/0+$/, "", out)
    sub(/\.$/, "", out)
    if (out == "-0") {
        out = "0"
    }
    return out
}

BEGIN {
    FS = "\t"
    bad = 0
    rows = 0
}

{
    if (substr($0, 1, 9) == "BASELINE\t") {
        if (NF != 6) {
            printf "bench/report.awk: malformed BASELINE row at line %d: %s\n", NR, $0 > "/dev/stderr"
            bad = 1
            next
        }
        suite = trim($2)
        slug = trim($3)
        unit = trim($4)
        blood = trim($5)
        go = trim($6)
        if (suite == "" || slug == "" || unit == "" || blood == "" || go == "" ||
            !numeric(blood) || !numeric(go)) {
            printf "bench/report.awk: incomplete BASELINE row at line %d: %s\n", NR, $0 > "/dev/stderr"
            bad = 1
            next
        }
        key = suite SUBSEP slug
        if (seen[key]++) {
            printf "bench/report.awk: duplicate BASELINE row for %s/%s at line %d\n", suite, slug, NR > "/dev/stderr"
            bad = 1
            next
        }
        rows++
        line[rows] = "| " suite " | " slug " | " unit " | " format_value(blood) " | " format_value(go) " |"
    } else if (substr($0, 1, 8) == "BASELINE") {
        printf "bench/report.awk: malformed BASELINE row at line %d: %s\n", NR, $0 > "/dev/stderr"
        bad = 1
    }
}

END {
    if (bad) {
        exit 1
    }
    if (!rows) {
        print "bench/report.awk: no BASELINE rows" > "/dev/stderr"
        exit 1
    }
    print "# DNS benchmark baseline"
    print ""
    print "| Suite | Benchmark | Unit | Blood | miekg |"
    print "| --- | --- | --- | ---: | ---: |"
    for (i = 1; i <= rows; i++) {
        print line[i]
    }
}
