package interop

import (
	"bytes"
	"crypto/sha1"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

var base32Hex = base32.HexEncoding.WithPadding(base32.NoPadding)

// nsecLabels are the labels random names are mostly made of: plain, mixed
// case, escaped, non-ASCII (Go and Blood lower-case them by Unicode's
// simple mapping) and the wildcard.
var nsecLabels = []string{
	"a", "b", "c", "x", "w", "y", "ns1", "A", "W", "Xx", "*", "-", "_tcp",
	"\\065", "\\097", "\\.", "\\.a", "a\\.", "\\000", "\\200", "\\255", "\\ ",
	"\u00c4", "\u00e4", "\u00df", "\u0130", "\u212a", "\u03a3", "\u0391b", "\u1e9e", "\u2c6f", "\u0345",
}

// refusedEscapes are labels with escapes Blood's packer refuses and miekg
// takes (the digits literally, or modulo 256).
var refusedEscapes = []string{"\\1x", "\\12", "\\256", "\\300"}

// nsecName is a random name from r under zone: up to four labels, now
// and then a long label, a name near the 255-octet limit, the zone, the
// root or the empty name, or a relative name.
func nsecName(r *rand.Rand, zone string) string {
	switch r.Intn(40) {
	case 0:
		return ""
	case 1:
		return "."
	case 2:
		return zone
	case 3:
		return strings.Repeat("a", 62+r.Intn(3)) + "." + zone
	case 4:
		// 63-octet labels up to the limit: 4 of them make 256 octets.
		n := 3 + r.Intn(2)
		var l []string
		for i := 0; i < n; i++ {
			l = append(l, strings.Repeat(string(rune('a'+i)), 63-r.Intn(2)))
		}
		return strings.Join(l, ".") + "."
	case 5:
		return "a..b." + zone
	}
	var l []string
	for n := r.Intn(4); n >= 0; n-- {
		switch r.Intn(60) {
		case 0, 1, 2, 3, 4, 5, 6, 7, 8, 9:
			l = append(l, randomLabel(r))
		case 10:
			l = append(l, pick(r, refusedEscapes))
		default:
			l = append(l, pick(r, nsecLabels))
		}
	}
	name := strings.Join(l, ".") + "." + zone
	if r.Intn(20) == 0 {
		name = strings.TrimSuffix(name, ".")
	}
	return name
}

func randomLabel(r *rand.Rand) string {
	const chars = "abcXYZ019-_*"
	b := make([]byte, 1+r.Intn(8))
	for i := range b {
		b[i] = chars[r.Intn(len(chars))]
	}
	return string(b)
}

// nsec3Zones are the zones NSEC3 owners and names are in.
var nsec3Zones = []string{"example.", "EXAMPLE.", "Example.", "org.", "a.example.", "\\065.example.", "\u00c4.example."}

// safeHashName is miekg's HashName and whether it panicked (a name of 256
// octets, one past its buffer).
func safeHashName(name string, ha uint8, iter uint16, salt string) (h string, panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	return dns.HashName(name, ha, iter, salt), false
}

// safeCover is miekg's Cover and Match of name, and whether they panicked.
func safeCover(rr *dns.NSEC3, name string) (cover, match, panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	return rr.Cover(name), rr.Match(name), false
}

// emptyHashCover is miekg's Cover and Match of name with its hash taken as
// the empty text, as for a name that does not pack: the record with
// another hash algorithm.
func emptyHashCover(rr *dns.NSEC3, name string) (bool, bool) {
	c := *rr
	c.Hash = 0
	return c.Cover(name), c.Match(name)
}

func bit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// TestNSEC3 compares Blood's hash_name, nsec3_cover and nsec3_match with
// miekg's HashName, Cover and Match on random names, owners, next hashes,
// salts and iteration counts, and the checked helpers with what they are
// defined as over miekg: none above the cap, for another algorithm or a
// name that does not hash, else miekg's answer.
func TestNSEC3(t *testing.T) { testNSEC3(t, 51) }

func testNSEC3(t *testing.T, seed int64) {
	r := rand.New(rand.NewSource(seed))
	type nsec3Case struct {
		name string
		rr   *dns.NSEC3
		cap  uint16
	}
	var cases []nsec3Case
	for i := 0; i < 3000; i++ {
		zone := pick(r, nsec3Zones)
		ha := uint8(dns.SHA1)
		if r.Intn(15) == 0 {
			ha = []uint8{0, 2, 255}[r.Intn(3)]
		}
		iter := []uint16{0, 0, 1, 2, 12, 150}[r.Intn(6)]
		if r.Intn(150) == 0 {
			iter = uint16(r.Intn(65536))
		}
		salt := make([]byte, []int{0, 0, 1, 4, 8, 255}[r.Intn(6)])
		r.Read(salt)
		saltHex := hex.EncodeToString(salt)
		if r.Intn(2) == 0 {
			saltHex = strings.ToUpper(saltHex)
		}
		// The owner hashes a name of the zone, or is random base32hex
		// (or other text); the next hash likewise, or equals it.
		ownerHash, _ := safeHashName(nsecName(r, zone), dns.SHA1, iter, saltHex)
		if ownerHash == "" || r.Intn(3) == 0 {
			b := make([]byte, 20)
			r.Read(b)
			ownerHash = base32Hex.EncodeToString(b)
		}
		if r.Intn(10) == 0 {
			ownerHash = strings.ToLower(ownerHash)
		}
		if r.Intn(30) == 0 {
			ownerHash = pick(r, []string{"", "*", "zz", "\\.", ownerHash[:31], ownerHash + "0", ownerHash[:31] + "z", ownerHash[:31] + "W"})
		}
		owner := ownerHash + "." + zone
		if r.Intn(30) == 0 {
			owner = pick(r, []string{ownerHash + ".", zone, ".", ownerHash})
		}
		next := make([]byte, 20)
		r.Read(next)
		switch r.Intn(6) {
		case 0:
			if b, err := base32Hex.DecodeString(strings.ToUpper(ownerHash)); err == nil {
				next = b
			}
		case 1:
			next = next[:r.Intn(20)]
		}
		name := nsecName(r, zone)
		if r.Intn(4) == 0 {
			// A name whose hash is the owner's, or near it.
			name = nsecName(r, pick(r, nsec3Zones))
		}
		rr := &dns.NSEC3{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET}, Hash: ha, Iterations: iter, Salt: saltHex, NextDomain: base32Hex.EncodeToString(next)}
		if r.Intn(3) == 0 {
			// The record of the name itself, or the one before it.
			if h, _ := safeHashName(name, dns.SHA1, iter, saltHex); h != "" {
				rr.Hdr.Name = h + "." + zone
				switch r.Intn(3) {
				case 0:
					// A chain of one record.
					rr.NextDomain = h
				case 1:
					b, _ := base32Hex.DecodeString(h)
					b[19]++
					rr.NextDomain = base32Hex.EncodeToString(b)
					b[19] -= 2
					rr.Hdr.Name = base32Hex.EncodeToString(b) + "." + zone
				}
			}
		}
		cases = append(cases, nsec3Case{name, rr, []uint16{0, 12, 150, 65535}[r.Intn(4)]})
	}
	var in bytes.Buffer
	for _, c := range cases {
		salt, _ := hex.DecodeString(c.rr.Salt)
		next, _ := base32Hex.DecodeString(c.rr.NextDomain)
		fmt.Fprintf(&in, "%x\t%d\t%d\t%x\t%x\t%x\t%d\n", c.name, c.rr.Hash, c.rr.Iterations, salt, c.rr.Hdr.Name, next, c.cap)
	}
	cmd := oracle(t, "nsec3")
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(cases) {
		t.Fatalf("%d rows for %d cases", len(rows), len(cases))
	}
	counts := map[string]int{}
	for i, c := range cases {
		h, panicked := safeHashName(c.name, c.rr.Hash, c.rr.Iterations, c.rr.Salt)
		cover, match, coverPanicked := safeCover(c.rr, c.name)
		bucket := ""
		if panicked || (h != "" && badNameEscape(strings.ToLower(c.name))) {
			// A name of 256 octets panics in miekg, and Blood refuses
			// it; a name with an escape Blood's packer refuses (README)
			// hashes in miekg only. Blood has no hash, and compares
			// as miekg does for a name without one.
			cover, match = emptyHashCover(c.rr, c.name)
			h = ""
			bucket = "refused escape"
			if panicked {
				bucket = "256-octet name"
			}
		} else if coverPanicked {
			t.Errorf("%q in %s: Cover panics, HashName does not", c.name, c.rr)
			continue
		}
		wantHash := h
		if wantHash == "" {
			wantHash = "none"
		}
		ccover, cmatch := checkedNSEC3(c.rr, c.name, h, c.cap)
		if ccover != "none" && ccover != bit(cover && h != strings.ToUpper(strings.SplitN(c.rr.Hdr.Name, ".", 2)[0])) {
			t.Errorf("%q in %s: the RFC 5155 interval %s is not miekg's Cover %v without the owner", c.name, c.rr, ccover, cover)
		}
		want := strings.Join([]string{wantHash, bit(cover), bit(match), ccover, cmatch}, "\t")
		if rows[i] != want {
			t.Errorf("%q in %s (cap %d):\n want %s\n  got %s", c.name, c.rr, c.cap, want, rows[i])
			continue
		}
		switch {
		case bucket != "":
			counts[bucket]++
		case wantHash == "none":
			counts["no hash"]++
		case match:
			counts["match"]++
		case cover:
			counts["cover"]++
		default:
			counts["neither"]++
		}
		if cover && ccover == "0" {
			counts["owner hash checked 0"]++
		}
		if ccover == "none" && wantHash != "none" {
			counts["checked none"]++
		}
	}
	t.Logf("%d cases: %v", len(cases), counts)
}

// checkedNSEC3 is the expected nsec3_cover_checked and nsec3_match_checked
// of name (hash h, "" if none): none above the cap, for another algorithm,
// a name that does not hash, an owner whose first label is not a SHA-1
// hash in base32hex or has no zone after it, or a next hash not of 20
// octets. Otherwise cover is RFC 5155 section 8.3's open interval over the
// hash octets, wrapping round when owner >= next, and match is equality;
// both need name in the owner's zone.
func checkedNSEC3(rr *dns.NSEC3, name, h string, cap uint16) (string, string) {
	next, err := base32Hex.DecodeString(rr.NextDomain)
	idx := dns.Split(rr.Hdr.Name)
	if rr.Iterations > cap || rr.Hash != dns.SHA1 || h == "" || err != nil || len(next) != 20 || len(idx) < 2 {
		return "none", "none"
	}
	label := strings.ToUpper(rr.Hdr.Name[:idx[1]-1])
	owner, err := base32Hex.DecodeString(label)
	if len(label) != 32 || err != nil || len(owner) != 20 {
		return "none", "none"
	}
	if !dns.IsSubDomain(strings.ToUpper(rr.Hdr.Name[idx[1]:]), strings.ToUpper(name)) {
		return "0", "0"
	}
	q, _ := base32Hex.DecodeString(h)
	var cover bool
	if bytes.Compare(owner, next) < 0 {
		cover = bytes.Compare(owner, q) < 0 && bytes.Compare(q, next) < 0
	} else {
		cover = bytes.Compare(q, owner) > 0 || bytes.Compare(q, next) < 0
	}
	return bit(cover), bit(bytes.Equal(owner, q))
}

// TestNSEC3Vectors checks miekg against the RFC 5155 Appendix A hashes
// the Blood unit tests use, so both sides agree on the vectors.
func TestNSEC3Vectors(t *testing.T) {
	for name, want := range map[string]string{
		"example.":       "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM",
		"x.y.w.example.": "2VPTU5TIMAMQTTGL4LUU9KG21E0AOR3S",
		"*.x.w.example.": "92PQNEEGTAUE7PJATC3L3QNK738C6V5M",
		"":               "R8SQ7RIUDD5GQCILNVNPAO0OI2NTG1O9",
	} {
		salt, iter := "aabbccdd", uint16(12)
		if name == "" {
			salt, iter = "", 0
		}
		if got := dns.HashName(name, dns.SHA1, iter, salt); got != want {
			t.Errorf("HashName(%q) = %s, want %s", name, got, want)
		}
	}
	// The empty name packs to nothing: SHA-1 of the empty salt.
	if got := base32Hex.EncodeToString(sha1.New().Sum(nil)); got != "R8SQ7RIUDD5GQCILNVNPAO0OI2NTG1O9" {
		t.Errorf("empty: %s", got)
	}
	// miekg keeps a lower-case next hash as typed, so x.y.w.example.
	// (2VPTU5...) sorts before "2t7b..." and is covered; Blood holds the
	// octets and does not cover it (nsec_tests.blood).
	rr, err := dns.NewRR("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example. 3600 IN NSEC3 1 1 12 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojr MX NS SOA")
	if err != nil || !rr.(*dns.NSEC3).Cover("x.y.w.example.") {
		t.Errorf("miekg's lower-case next hash: %v %v", rr, err)
	}
	rr, _ = dns.NewRR("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example. 3600 IN NSEC3 1 1 12 aabbccdd 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR MX NS SOA")
	if rr.(*dns.NSEC3).Cover("x.y.w.example.") {
		t.Errorf("miekg's upper-case next hash covers x.y.w.example.")
	}
}

// canonicalLabels is the RFC 4034 section 6.1 form of name, made
// absolute: its labels right to left (compared with ASCII letters
// lower-cased), from miekg's PackDomainName; false if it does not pack
// (or panics).
func canonicalLabels(name string) (labels [][]byte, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	buf := make([]byte, 255)
	n, err := dns.PackDomainName(dns.Fqdn(name), buf, 0, nil, false)
	if err != nil {
		return nil, false
	}
	w := buf[:n]
	for at := 0; w[at] != 0; at += 1 + int(w[at]) {
		labels = append([][]byte{w[at+1 : at+1+int(w[at])]}, labels...)
	}
	return labels, true
}

func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		out[i] = c
	}
	return out
}

func labelsCompare(a, b [][]byte) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := bytes.Compare(asciiLower(a[i]), asciiLower(b[i])); c != 0 {
			return c
		}
	}
	return len(a) - len(b)
}

func labelsBelow(parent, child [][]byte) bool {
	return len(child) > len(parent) && labelsCompare(parent, child[:len(parent)]) == 0
}

// nsecZone is a random signed zone: its apex and its NSEC chain, the
// owners sorted with sort.Slice and labelsCompare, each record's next
// name the following owner and the last record's the apex. Some names are
// delegations (NS without SOA) or DNAMEs; the names below them are
// occluded and not in the chain (RFC 4035 section 2.3), and nor are empty
// non-terminals.
type nsecZone struct {
	apex   string
	owners []string
	labels [][][]byte
	types  [][]uint16
	cuts   []string
}

func newNSECZone(r *rand.Rand) nsecZone {
	z := nsecZone{apex: pick(r, []string{"example.", "EXAMPLE.", "a.example.", "org.", "\\065.example.", "\u00c4.example."})}
	names := []string{z.apex}
	types := [][]uint16{{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY}}
	for n := 1 + r.Intn(12); n > 0; n-- {
		name := belowName(r, pick(r, names))
		if _, ok := canonicalLabels(name); !ok || badNameEscape(name) {
			continue
		}
		ts := []uint16{dns.TypeRRSIG, dns.TypeNSEC}
		switch r.Intn(6) {
		case 0:
			ts = append(ts, dns.TypeNS)
			if r.Intn(2) == 0 {
				ts = append(ts, dns.TypeDS)
			}
		case 1:
			ts = append(ts, dns.TypeDNAME)
		default:
			ts = append(ts, dns.TypeA)
		}
		if r.Intn(4) == 0 {
			ts = append(ts, dns.TypeMX)
		}
		names = append(names, name)
		types = append(types, ts)
	}
	type entry struct {
		name   string
		labels [][]byte
		types  []uint16
	}
	var es []entry
	for i, name := range names {
		l, _ := canonicalLabels(name)
		es = append(es, entry{name, l, types[i]})
	}
	// The first of names equal in the canonical order stays.
	var kept []entry
	for _, e := range es {
		dup := false
		for _, k := range kept {
			if labelsCompare(k.labels, e.labels) == 0 {
				dup = true
			}
		}
		if !dup {
			kept = append(kept, e)
		}
	}
	for _, e := range kept {
		if hasType(e.types, dns.TypeDNAME) || (hasType(e.types, dns.TypeNS) && !hasType(e.types, dns.TypeSOA)) {
			z.cuts = append(z.cuts, e.name)
		}
	}
	var chain []entry
	for _, e := range kept {
		occluded := false
		for _, k := range kept {
			if (hasType(k.types, dns.TypeDNAME) || (hasType(k.types, dns.TypeNS) && !hasType(k.types, dns.TypeSOA))) && labelsBelow(k.labels, e.labels) {
				occluded = true
			}
		}
		if !occluded {
			chain = append(chain, e)
		}
	}
	sort.Slice(chain, func(i, j int) bool { return labelsCompare(chain[i].labels, chain[j].labels) < 0 })
	for _, e := range chain {
		z.owners = append(z.owners, e.name)
		z.labels = append(z.labels, e.labels)
		z.types = append(z.types, e.types)
	}
	return z
}

// belowName is a name one to three labels below parent.
func belowName(r *rand.Rand, parent string) string {
	var l []string
	for n := r.Intn(3); n >= 0; n-- {
		if r.Intn(5) == 0 {
			l = append(l, randomLabel(r))
		} else {
			l = append(l, pick(r, nsecLabels))
		}
	}
	return strings.Join(l, ".") + "." + parent
}

func hasType(ts []uint16, t uint16) bool {
	for _, u := range ts {
		if u == t {
			return true
		}
	}
	return false
}

// query is a name to ask the zone about: an owner (in another case), a
// name below one or below a cut, an empty non-terminal, the apex, a name
// outside the zone, or a random one, invalid or with an escape Blood
// refuses now and then.
func (z nsecZone) query(r *rand.Rand) string {
	switch r.Intn(10) {
	case 0:
		return strings.ToUpper(pick(r, z.owners))
	case 1:
		return pick(r, z.owners)
	case 2:
		if len(z.cuts) > 0 {
			return belowName(r, pick(r, z.cuts))
		}
	case 3:
		// The parent of an owner: an empty non-terminal, or the apex.
		o := pick(r, z.owners)
		if i := strings.Index(o, "."); i >= 0 && i+1 < len(o) && dns.IsSubDomain(z.apex, o[i+1:]) {
			return o[i+1:]
		}
	case 4:
		return nsecName(r, pick(r, []string{"net.", "example.", "a.example.", "."}))
	case 5:
		return nsecName(r, z.apex)
	}
	return belowName(r, pick(r, z.owners))
}

// cover is the expected nsec_cover of name by the zone's record i: name
// is valid and below the apex, not an owner, record i is its predecessor
// in the chain, and record i is not a delegation or DNAME with name below
// it (RFC 6840 section 4.1). The reason names the bucket.
func (z nsecZone) cover(i int, name string) (bool, string) {
	q, ok := canonicalLabels(name)
	if !ok || badNameEscape(name) {
		return false, "invalid"
	}
	if !labelsBelow(z.labels[0], q) {
		if labelsCompare(z.labels[0], q) == 0 {
			return false, "owner"
		}
		return false, "outside"
	}
	pred := 0
	for j, l := range z.labels {
		c := labelsCompare(l, q)
		if c == 0 {
			return false, "owner"
		}
		if c < 0 {
			pred = j
		}
	}
	if pred != i {
		return false, "not predecessor"
	}
	ts := z.types[i]
	if (hasType(ts, dns.TypeDNAME) || (hasType(ts, dns.TypeNS) && !hasType(ts, dns.TypeSOA))) && labelsBelow(z.labels[i], q) {
		return false, "below cut"
	}
	return true, "cover"
}

// TestNSEC checks Blood's nsec_cover against the chains of random zones:
// a name is covered by its predecessor in the chain only, never if it is
// an owner, outside the zone or below a delegation or DNAME. nsec_match
// and canonical_compare are checked against the RFC 4034 order computed
// here over miekg's PackDomainName (miekg has no NSEC cover or canonical
// compare).
func TestNSEC(t *testing.T) { testNSEC(t, 53) }

func testNSEC(t *testing.T, seed int64) {
	r := rand.New(rand.NewSource(seed))
	type nsecCase struct {
		zone        nsecZone
		i           int
		name, other string
	}
	var cases []nsecCase
	for len(cases) < 4000 {
		z := newNSECZone(r)
		for k := 0; k < 15; k++ {
			name := z.query(r)
			// Its predecessor's record mostly, or any record.
			i := r.Intn(len(z.owners))
			if q, ok := canonicalLabels(name); ok && r.Intn(3) != 0 {
				for j, l := range z.labels {
					if labelsCompare(l, q) < 0 {
						i = j
					}
				}
			}
			other := z.query(r)
			if r.Intn(4) == 0 {
				other = strings.ToUpper(name)
			}
			cases = append(cases, nsecCase{z, i, name, other})
		}
	}
	var in bytes.Buffer
	for _, c := range cases {
		var ts []string
		for _, t := range c.zone.types[c.i] {
			ts = append(ts, fmt.Sprint(t))
		}
		next := c.zone.owners[(c.i+1)%len(c.zone.owners)]
		fmt.Fprintf(&in, "%x\t%x\t%s\t%x\t%x\n", c.zone.owners[c.i], next, strings.Join(ts, ","), c.name, c.other)
	}
	cmd := oracle(t, "nsec")
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(cases) {
		t.Fatalf("%d rows for %d cases", len(rows), len(cases))
	}
	counts := map[string]int{}
	for i, c := range cases {
		cover, why := c.zone.cover(c.i, c.name)
		q, ok := canonicalLabels(c.name)
		ok = ok && !badNameEscape(c.name)
		match := ok && labelsCompare(c.zone.labels[c.i], q) == 0
		order := "error"
		if p, ok2 := canonicalLabels(c.other); ok && ok2 && !badNameEscape(c.other) {
			order = []string{"<", "=", ">"}[sign(labelsCompare(q, p))+1]
		}
		want := strings.Join([]string{bit(cover), bit(match), order}, "\t")
		if rows[i] != want {
			t.Errorf("zone %q record %d (%q, %v), name %q, other %q:\n want %s\n  got %s", c.zone.owners, c.i, c.zone.owners[c.i], c.zone.types[c.i], c.name, c.other, want, rows[i])
			continue
		}
		if badNameEscape(c.name) || badNameEscape(c.other) {
			// An escape Blood's packer refuses (README): the name does
			// not pack in Blood, where it does in miekg.
			counts["refused escape"]++
		}
		if match {
			why = "match"
		}
		counts[why]++
		counts["order "+order]++
	}
	t.Logf("%d cases: %v", len(cases), counts)
}

// TestNSECOrder sorts RFC 4034 section 6.1's example names, shuffled,
// with labelsCompare, the order TestNSEC holds Blood to.
func TestNSECOrder(t *testing.T) {
	want := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.", "\\001.z.example.", "*.z.example.", "\\200.z.example."}
	r := rand.New(rand.NewSource(55))
	for k := 0; k < 50; k++ {
		got := append([]string(nil), want...)
		r.Shuffle(len(got), func(i, j int) { got[i], got[j] = got[j], got[i] })
		sort.Slice(got, func(i, j int) bool {
			a, _ := canonicalLabels(got[i])
			b, _ := canonicalLabels(got[j])
			return labelsCompare(a, b) < 0
		})
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("sorted: %q", got)
		}
	}
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
