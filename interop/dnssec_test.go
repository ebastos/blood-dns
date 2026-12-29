package interop

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// rawSignatureData and wireSlice are miekg v1.1.57's (dnssec.go), which it
// does not export, with r.copy() written as dns.Copy(r).
type wireSlice [][]byte

func (p wireSlice) Len() int      { return len(p) }
func (p wireSlice) Swap(i, j int) { p[i], p[j] = p[j], p[i] }
func (p wireSlice) Less(i, j int) bool {
	_, ioff, _ := dns.UnpackDomainName(p[i], 0)
	_, joff, _ := dns.UnpackDomainName(p[j], 0)
	return bytes.Compare(p[i][ioff+10:], p[j][joff+10:]) < 0
}

// Return the raw signature data.
func rawSignatureData(rrset []dns.RR, s *dns.RRSIG) (buf []byte, err error) {
	wires := make(wireSlice, len(rrset))
	for i, r := range rrset {
		r1 := dns.Copy(r)
		h := r1.Header()
		h.Ttl = s.OrigTtl
		labels := dns.SplitDomainName(h.Name)
		// 6.2. Canonical RR Form. (4) - wildcards
		if len(labels) > int(s.Labels) {
			// Wildcard
			h.Name = "*." + strings.Join(labels[len(labels)-int(s.Labels):], ".") + "."
		}
		// RFC 4034: 6.2.  Canonical RR Form. (2) - domain name to lowercase
		h.Name = dns.CanonicalName(h.Name)
		// 6.2. Canonical RR Form. (3) - domain rdata to lowercase.
		//   NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR,
		//   HINFO, MINFO, MX, RP, AFSDB, RT, SIG, PX, NXT, NAPTR, KX,
		//   SRV, DNAME, A6
		//
		// RFC 6840 - Clarifications and Implementation Notes for DNS Security (DNSSEC):
		//	Section 6.2 of [RFC4034] also erroneously lists HINFO as a record
		//	that needs conversion to lowercase, and twice at that.  Since HINFO
		//	records contain no domain names, they are not subject to case
		//	conversion.
		switch x := r1.(type) {
		case *dns.NS:
			x.Ns = dns.CanonicalName(x.Ns)
		case *dns.MD:
			x.Md = dns.CanonicalName(x.Md)
		case *dns.MF:
			x.Mf = dns.CanonicalName(x.Mf)
		case *dns.CNAME:
			x.Target = dns.CanonicalName(x.Target)
		case *dns.SOA:
			x.Ns = dns.CanonicalName(x.Ns)
			x.Mbox = dns.CanonicalName(x.Mbox)
		case *dns.MB:
			x.Mb = dns.CanonicalName(x.Mb)
		case *dns.MG:
			x.Mg = dns.CanonicalName(x.Mg)
		case *dns.MR:
			x.Mr = dns.CanonicalName(x.Mr)
		case *dns.PTR:
			x.Ptr = dns.CanonicalName(x.Ptr)
		case *dns.MINFO:
			x.Rmail = dns.CanonicalName(x.Rmail)
			x.Email = dns.CanonicalName(x.Email)
		case *dns.MX:
			x.Mx = dns.CanonicalName(x.Mx)
		case *dns.RP:
			x.Mbox = dns.CanonicalName(x.Mbox)
			x.Txt = dns.CanonicalName(x.Txt)
		case *dns.AFSDB:
			x.Hostname = dns.CanonicalName(x.Hostname)
		case *dns.RT:
			x.Host = dns.CanonicalName(x.Host)
		case *dns.SIG:
			x.SignerName = dns.CanonicalName(x.SignerName)
		case *dns.PX:
			x.Map822 = dns.CanonicalName(x.Map822)
			x.Mapx400 = dns.CanonicalName(x.Mapx400)
		case *dns.NAPTR:
			x.Replacement = dns.CanonicalName(x.Replacement)
		case *dns.KX:
			x.Exchanger = dns.CanonicalName(x.Exchanger)
		case *dns.SRV:
			x.Target = dns.CanonicalName(x.Target)
		case *dns.DNAME:
			x.Target = dns.CanonicalName(x.Target)
		}
		// 6.2. Canonical RR Form. (5) - origTTL
		wire := make([]byte, dns.Len(r1)+1) // +1 to be safe(r)
		off, err1 := dns.PackRR(r1, wire, 0, nil, false)
		if err1 != nil {
			return nil, err1
		}
		wire = wire[:off]
		wires[i] = wire
	}
	sort.Sort(wires)
	for i, wire := range wires {
		if i > 0 && bytes.Equal(wire, wires[i-1]) {
			continue
		}
		buf = append(buf, wire...)
	}
	return buf, nil
}

// dnssecCase is a message whose answer section is the input, with the
// RRSIG original TTL and label count canonical_rrset takes.
type dnssecCase struct {
	wire    []byte
	origTTL uint32
	labels  uint8
}

// keyTag is miekg's KeyTag of the first answer's DNSKEY layout, "-" for
// another record and "panic" where miekg panics (an RSAMD5 key of 2
// octets).
func keyTag(rr dns.RR) (s string) {
	defer func() {
		if recover() != nil {
			s = "panic"
		}
	}()
	k := dnskeyOf(rr)
	if k == nil {
		return "-"
	}
	return fmt.Sprint(k.KeyTag())
}

func dnskeyOf(rr dns.RR) *dns.DNSKEY {
	switch k := rr.(type) {
	case *dns.DNSKEY:
		return k
	case *dns.CDNSKEY:
		return &k.DNSKEY
	case *dns.KEY:
		return &k.DNSKEY
	}
	return nil
}

// toDS is the hex of a message holding miekg's ToDS, as the oracle packs
// it, or "nil" or "panic".
func toDS(rr dns.RR, h uint8) (s string) {
	defer func() {
		if recover() != nil {
			s = "panic"
		}
	}()
	k := dnskeyOf(rr)
	if k == nil {
		return "nil"
	}
	ds := k.ToDS(h)
	if ds == nil {
		return "nil"
	}
	m := new(dns.Msg)
	m.Answer = []dns.RR{ds}
	wire, err := m.Pack()
	if err != nil {
		return "packerr " + err.Error()
	}
	return hex.EncodeToString(wire)
}

// flipCase swaps the case of ASCII letters in b, each with probability
// 1/2.
func flipCase(r *rand.Rand, b []byte) {
	for i, c := range b {
		if (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') && r.Intn(2) == 0 {
			b[i] = c ^ 0x20
		}
	}
}

// caseVariant is rr with letters in its owner and RDATA octets (names
// among them) flipped at random, or rr itself if that does not unpack.
func caseVariant(r *rand.Rand, rr dns.RR) dns.RR {
	buf := make([]byte, dns.Len(rr)+64)
	n, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		return rr
	}
	flipCase(r, buf[:n])
	v, _, err := dns.UnpackRR(buf[:n], 0)
	if err != nil {
		return rr
	}
	return v
}

func keyRR(r *rand.Rand, name string) dns.RR {
	algs := []uint8{1, 1, 5, 8, 13, 14, 15, 16, uint8(r.Intn(256))}
	k := dns.DNSKEY{Flags: uint16(r.Intn(65536)), Protocol: uint8(r.Intn(256)), Algorithm: algs[r.Intn(len(algs))]}
	if r.Intn(2) == 0 {
		k.Flags, k.Protocol = []uint16{256, 257}[r.Intn(2)], 3
	}
	n := r.Intn(300)
	switch r.Intn(6) {
	case 0:
		n = r.Intn(5)
	case 1:
		n = 4090 + r.Intn(5)
	}
	key := make([]byte, n)
	r.Read(key)
	k.PublicKey = base64.StdEncoding.EncodeToString(key)
	classes := []uint16{dns.ClassINET, dns.ClassCHAOS, 77}
	hdr := dns.RR_Header{Name: name, Class: classes[r.Intn(len(classes))], Ttl: r.Uint32()}
	switch r.Intn(4) {
	case 0:
		hdr.Rrtype = dns.TypeKEY
		k.Hdr = hdr
		return &dns.KEY{DNSKEY: k}
	case 1:
		hdr.Rrtype = dns.TypeCDNSKEY
		k.Hdr = hdr
		return &dns.CDNSKEY{DNSKEY: k}
	}
	hdr.Rrtype = dns.TypeDNSKEY
	k.Hdr = hdr
	return &k
}

// emptyNamed counts the root names miekg's rawSignatureData packs for
// records in rrset without RDATA: one for each name of a type whose RDATA
// is only names it lower-cases (types with other fields pack those too).
func emptyNamed(rrset []dns.RR) int {
	n := 0
	for _, rr := range rrset {
		if rr.Header().Rdlength != 0 {
			continue
		}
		switch rr.Header().Rrtype {
		case dns.TypeNS, dns.TypeMD, dns.TypeMF, dns.TypeCNAME, dns.TypeMB, dns.TypeMG, dns.TypeMR, dns.TypePTR, dns.TypeDNAME:
			n++
		case dns.TypeMINFO, dns.TypeRP:
			n += 2
		}
	}
	return n
}

// zeroTagDS is the hex of a message holding the DS that Blood gives for a
// key whose miekg KeyTag panics: miekg ToDS's digest over the canonical
// owner and key RDATA, with key tag 0. h is 1, 2 or 4.
func zeroTagDS(rr dns.RR, h uint8) string {
	k := dnskeyOf(rr)
	owner := make([]byte, 256)
	off, err := dns.PackDomainName(dns.CanonicalName(k.Hdr.Name), owner, 0, nil, false)
	if err != nil {
		return "packerr " + err.Error()
	}
	key, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil {
		return "b64err " + err.Error()
	}
	data := append(owner[:off], byte(k.Flags>>8), byte(k.Flags), k.Protocol, k.Algorithm)
	data = append(data, key...)
	var sum []byte
	switch h {
	case dns.SHA1:
		d := sha1.Sum(data)
		sum = d[:]
	case dns.SHA256:
		d := sha256.Sum256(data)
		sum = d[:]
	case dns.SHA384:
		d := sha512.Sum384(data)
		sum = d[:]
	}
	ds := &dns.DS{Hdr: k.Hdr, KeyTag: 0, Algorithm: k.Algorithm, DigestType: h, Digest: strings.ToUpper(hex.EncodeToString(sum))}
	ds.Hdr.Rrtype = dns.TypeDS
	m := new(dns.Msg)
	m.Answer = []dns.RR{ds}
	wire, err := m.Pack()
	if err != nil {
		return "packerr " + err.Error()
	}
	return hex.EncodeToString(wire)
}

// emptyRdataSignatureData is rawSignatureData as Blood makes it: each
// record's canonical wire from miekg, but with no RDATA (RDLENGTH 0) for
// a record without RDATA of a type emptyNamed counts, where miekg packs a
// root name for each name; then miekg's sort and duplicate removal.
func emptyRdataSignatureData(rrset []dns.RR, s *dns.RRSIG) ([]byte, error) {
	wires := make(wireSlice, len(rrset))
	for i, r := range rrset {
		w, err := rawSignatureData([]dns.RR{r}, s)
		if err != nil {
			return nil, err
		}
		if n := emptyNamed([]dns.RR{r}); n > 0 {
			if len(w) < n+2 || !bytes.Equal(w[len(w)-n:], make([]byte, n)) {
				return nil, fmt.Errorf("%v: no %d root names to remove", r, n)
			}
			w = w[:len(w)-n]
			w[len(w)-2], w[len(w)-1] = 0, 0
		}
		wires[i] = w
	}
	sort.Sort(wires)
	var buf []byte
	for i, w := range wires {
		if i > 0 && bytes.Equal(w, wires[i-1]) {
			continue
		}
		buf = append(buf, w...)
	}
	return buf, nil
}

func dnssecEdges() []string {
	return []string{
		"dskey.example.com. 86400 IN DNSKEY 256 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==",
		"DSKEY.Example.COM. 86400 IN DNSKEY 256 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==",
		"a. DNSKEY 256 3 1 AQ==", "a. DNSKEY 256 3 1 AQI=", "a. DNSKEY 256 3 1 AQID", "a. KEY 256 3 1 AQIDBA==",
		"\\065\\.B.c. CDNSKEY 257 3 8 AwEAAQ==", "a. A 192.0.2.1",
	}
}

// dnssecSets are RRsets, some mixed, for canonical_rrset.
func dnssecSets() [][]string {
	return [][]string{
		{"A.Example. 5 IN MX 20 Mail.Example.", "a.example. 7 IN MX 10 B.example.", "a.EXAMPLE. 9 IN MX 20 mail.example."},
		{"a.example. 5 IN A 192.0.2.2", "a.example. 5 CH A 192.0.2.1", "a.example. 5 IN A 192.0.2.2"},
		{"x.Y.example. 5 IN A 192.0.2.1"}, {". 5 IN A 192.0.2.1"}, {"x\\.y.Z. 5 IN TXT x"},
		{"a.example. 5 IN NSEC B.Example. A", "a.example. 5 IN HINFO \"CPU\" \"OS\"", "a.example. 5 IN RRSIG A 8 2 3600 20300101000000 20200101000000 1 Signer.Example. AAAA"},
		{"a.example. 5 IN NAPTR 1 2 \"S\" \"SIP\" \"\" Repl.Example.", "a.example. 5 IN SOA NS.example. Host.Example. 1 2 3 4 5", "a.example. 5 IN SRV 1 2 3 T.Example.", "a.example. 5 IN SIG A 8 2 3600 20300101000000 20200101000000 1 Signer.Example. AAAA"},
		{"a. MD M.D.", "a. MF M.F.", "a. MB M.B.", "a. MG M.G.", "a. MR M.R.", "a. MINFO R.M. E.M.", "a. RP M.B. T.X.", "a. AFSDB 1 H.N.", "a. RT 1 H.N.", "a. PX 1 M.A. X.A.", "a. KX 1 E.X.", "a. DNAME T.D.", "a. CNAME T.C.", "a. PTR P.T.", "a. NS N.S."},
	}
}

func dnssecCorpus(r *rand.Rand) []dnssecCase {
	var cases []dnssecCase
	add := func(rrset []dns.RR) {
		m := new(dns.Msg)
		m.Answer = rrset
		wire, err := m.Pack()
		if err != nil || new(dns.Msg).Unpack(wire) != nil {
			// Some records miekg packs it does not unpack.
			return
		}
		labels := 0
		if len(rrset) > 0 {
			labels = dns.CountLabel(rrset[0].Header().Name)
		}
		for _, l := range []int{labels, labels - 1, labels + 1, 0, r.Intn(labels + 2)} {
			if l >= 0 && l < 256 {
				cases = append(cases, dnssecCase{wire, r.Uint32(), uint8(l)})
			}
		}
	}
	for _, s := range dnssecEdges() {
		rr, err := dns.NewRR(s)
		if err != nil {
			panic(err)
		}
		add([]dns.RR{rr})
	}
	add(nil)
	// Records without RDATA, from the wire: MG, a type whose RDATA name
	// miekg lower-cases, and A.
	for _, t := range []uint16{dns.TypeMG, dns.TypeA} {
		wire := []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 'a', 0, byte(t >> 8), byte(t), 0, 1, 0, 0, 0, 5, 0, 0}
		m := new(dns.Msg)
		if err := m.Unpack(wire); err != nil {
			panic(err)
		}
		add(m.Answer)
	}
	for _, set := range dnssecSets() {
		var rrset []dns.RR
		for _, s := range set {
			rr, err := dns.NewRR(s)
			if err != nil {
				panic(err)
			}
			rrset = append(rrset, rr)
		}
		add(rrset)
	}
	names := []string{".", "a.", "Example.ORG.", "x\\.Y.example.", "\\000\\255.b.", "*.W.example.", "\\@a.b\\092."}
	for i := 0; i < 300; i++ {
		add([]dns.RR{keyRR(r, names[r.Intn(len(names))])})
	}
	// Records of every type from the presentation corpus, each in a set
	// of up to 8 case variants and copies, now and then mixed with other
	// records. miekg sorts with sort.Sort, which is an insertion sort, so
	// stable, up to 12 records.
	var pool []dns.RR
	for _, f := range presentCorpus(rand.New(rand.NewSource(r.Int63()))) {
		m := new(dns.Msg)
		if m.Unpack(f.wire) != nil {
			continue
		}
		for _, rr := range append(append(m.Answer, m.Ns...), m.Extra...) {
			// Records without RDATA (RFC 2136 forms) are not signed, and
			// miekg packs some of them in ways it alone reads back.
			if rr.Header().Rrtype != dns.TypeOPT && rr.Header().Rdlength > 0 {
				pool = append(pool, rr)
			}
		}
	}
	for _, base := range pool {
		rrset := []dns.RR{base}
		for n := r.Intn(8); n > 0; n-- {
			switch r.Intn(5) {
			case 0:
				rrset = append(rrset, dns.Copy(base))
			case 1:
				other := dns.Copy(pool[r.Intn(len(pool))])
				other.Header().Name = base.Header().Name
				rrset = append(rrset, other)
			default:
				rrset = append(rrset, caseVariant(r, base))
			}
		}
		add(rrset)
	}
	return cases
}

func TestDNSSECHashing(t *testing.T) {
	cases := dnssecCorpus(rand.New(rand.NewSource(29)))
	var in bytes.Buffer
	for _, c := range cases {
		fmt.Fprintf(&in, "%x\t%d\t%d\n", c.wire, c.origTTL, c.labels)
	}
	cmd := oracle(t, "dnssec")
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
		m := new(dns.Msg)
		if err := m.Unpack(c.wire); err != nil {
			t.Fatalf("unpack: %v", err)
		}
		if rows[i] == "unpackerr" {
			t.Errorf("%v: Blood does not unpack", m.Answer)
			continue
		}
		f := strings.Split(rows[i], "\t")
		var first dns.RR
		if len(m.Answer) > 0 {
			first = m.Answer[0]
		}
		want := []string{keyTag(first)}
		for h := uint8(0); h < 7; h++ {
			want = append(want, toDS(first, h))
		}
		if want[0] == "panic" {
			// An RSAMD5 key of 2 octets: miekg's KeyTag slices from -1
			// and panics, so do its DS digests; Blood gives tag 0 and DS
			// records with tag 0 for the digest types it has.
			counts["RSAMD5 panic"]++
			if f[0] != "0" {
				t.Errorf("%v: RSAMD5 tag %s, want 0", first, f[0])
			}
			for h := uint8(0); h < 7; h++ {
				w := "nil"
				if h == dns.SHA1 || h == dns.SHA256 || h == dns.SHA384 {
					w = zeroTagDS(first, h)
				}
				if f[h+1] != w {
					t.Errorf("%v: RSAMD5 DS %d\n want %s\n  got %s", first, h, w, f[h+1])
				}
			}
		} else {
			if want[6] != "nil" && f[6] == "nil" {
				// Digest type 5 is GOST R 34.11-2012 (RFC 9558); miekg's
				// ToDS digests it with SHA-512 and Blood gives no DS (a
				// README divergence).
				counts["digest type 5"]++
				want[6] = "nil"
			}
			for j := range want {
				if f[j] != want[j] {
					t.Errorf("%v: field %d\n want %s\n  got %s", first, j, want[j], f[j])
				}
			}
			if want[0] != "-" {
				counts["key"]++
			}
		}
		raw, err := rawSignatureData(m.Answer, &dns.RRSIG{OrigTtl: c.origTTL, Labels: c.labels})
		wantSet := hex.EncodeToString(raw)
		if err != nil {
			wantSet = "err"
			counts["set err"]++
		} else {
			counts["set"]++
		}
		if n := emptyNamed(m.Answer); n > 0 && err == nil && f[8] != wantSet {
			// A record without RDATA (an RFC 2136 form) of a type whose
			// RDATA name miekg lower-cases: CanonicalName makes miekg's
			// empty name the root, one octet; Blood keeps no RDATA (a
			// README divergence).
			counts["empty RDATA name"]++
			empty, err := emptyRdataSignatureData(m.Answer, &dns.RRSIG{OrigTtl: c.origTTL, Labels: c.labels})
			if err != nil {
				t.Errorf("%v: %v", m.Answer, err)
			} else if w := hex.EncodeToString(empty); f[8] != w {
				t.Errorf("%v labels %d: canonical RRset without RDATA\n want %s\n  got %s", m.Answer, c.labels, w, f[8])
			}
		} else if f[8] != wantSet {
			t.Errorf("%v labels %d: canonical RRset\n want %s\n  got %s", m.Answer, c.labels, wantSet, f[8])
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	t.Logf("%d cases: %v", len(cases), counts)
}
