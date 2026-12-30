package interop

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/miekg/dns"
)

// unsupportedSigning is Blood's error for the algorithms miekg signs with
// and Blood does not (RSA and ECDSA).
const unsupportedSigning = "dns: unsupported algorithm for signing"

// ed25519HashRefused is miekg's outcome for an Ed25519 key under an RSA
// or ECDSA algorithm other than RSASHA512: crypto/ed25519 refuses the
// algorithm's hash.
const ed25519HashRefused = "pack ed25519: expected opts.HashFunc() zero (unhashed message, for standard Ed25519) or SHA-512 (for Ed25519ph)"

// miekgSignsUnsupported is whether want is what miekg does with an Ed25519
// key under the RSA or ECDSA algorithm alg: RSASHA512 hashes with SHA-512,
// so crypto/ed25519 signs (Ed25519ph); the other hashes are refused.
func miekgSignsUnsupported(alg uint8, want string) bool {
	if alg == dns.RSASHA512 {
		return want == "ok"
	}
	return isRSAOrECDSA(alg) && want == ed25519HashRefused
}

func isRSAOrECDSA(alg uint8) bool {
	switch alg {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384:
		return true
	}
	return false
}

// signOutcome is miekg's Sign error as the oracle prints it.
func signOutcome(err error) string {
	if err == nil {
		return "ok"
	}
	for _, e := range []error{dns.ErrAlg, dns.ErrKey, dns.ErrPrivKey, dns.ErrNoSig, dns.ErrRRset, dns.ErrSig} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "pack " + err.Error()
}

// rrsigFields is the oracle's rrsig_fields of sig.
func rrsigFields(sig *dns.RRSIG) string {
	b, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%x", sig.Hdr.Name, sig.Hdr.Class, sig.Hdr.Ttl, sig.TypeCovered, sig.Algorithm, sig.Labels, sig.OrigTtl, sig.Expiration, sig.Inception, sig.KeyTag, sig.SignerName, b)
}

// withoutSignature is fields with its last (the signature) dropped.
func withoutSignature(fields string) string {
	return fields[:strings.LastIndex(fields, "\t")]
}

type signCase struct {
	wire []byte
	seed []byte
	what string
}

// signCorpus is RRsets from signPool with RRSIG templates: miekg's sizes
// of owner, class, TTL, type, labels and signature are overwritten by
// Sign; the key tag, signer and algorithm are the caller's, and the
// original TTL is kept unless 0. Mostly one RRset signed with Ed25519 by
// its own key; also mixed sets, wildcards (`*x` is one to miekg), `*.`,
// empty sets, zero tags, case-flipped signers and other algorithms.
func signCorpus(r *rand.Rand) ([]signCase, map[string]int) {
	pool := signPool(rand.New(rand.NewSource(r.Int63())))
	var cases []signCase
	skipped := map[string]int{}
	algs := []uint8{0, 1, 3, 5, 6, 7, 8, 10, 12, 13, 14, 16, 99, 253}
	for _, base := range pool {
		for i := 0; i < 4; i++ {
			rrset := []dns.RR{dns.Copy(base)}
			what := "rrset"
			switch r.Intn(8) {
			case 0:
				what = "mixed"
				rrset = append(rrset, dns.Copy(pool[r.Intn(len(pool))]))
			case 1:
				what = "wildcard"
				labels := dns.SplitDomainName(base.Header().Name)
				parent := "."
				if len(labels) > 0 {
					parent = strings.Join(labels[r.Intn(len(labels)):], ".") + "."
				}
				prefix := []string{"*.", "*x.", "*"}[r.Intn(3)]
				if parent == "." && prefix != "*x." {
					prefix = "*"
				}
				rrset[0].Header().Name = prefix + parent
			case 2:
				what = "empty"
				rrset = nil
			}
			for n := r.Intn(3); n > 0 && len(rrset) > 0; n-- {
				v := dns.Copy(rrset[0])
				if c := caseVariant(r, v); c.Header().Rrtype == v.Header().Rrtype && c.Header().Class == v.Header().Class {
					v = c
					v.Header().Name = rrset[0].Header().Name
				}
				v.Header().Ttl = r.Uint32()
				rrset = append(rrset, v)
			}
			seed := make([]byte, ed25519.SeedSize)
			r.Read(seed)
			owner := base.Header().Name
			if len(rrset) > 0 {
				owner = rrset[0].Header().Name
			}
			k := &dns.DNSKEY{
				Hdr:       dns.RR_Header{Name: signerFor(r, owner), Rrtype: dns.TypeDNSKEY, Class: base.Header().Class, Ttl: 3600},
				Flags:     257,
				Protocol:  3,
				Algorithm: dns.ED25519,
				PublicKey: base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)),
			}
			sigBytes := make([]byte, r.Intn(80))
			r.Read(sigBytes)
			tmpl := &dns.RRSIG{
				Hdr:         dns.RR_Header{Name: []string{"tmpl.", "x.example.", "."}[r.Intn(3)], Rrtype: dns.TypeRRSIG, Class: uint16(r.Intn(5)), Ttl: r.Uint32()},
				TypeCovered: uint16(r.Intn(70)),
				Algorithm:   dns.ED25519,
				Labels:      uint8(r.Intn(256)),
				Expiration:  r.Uint32(),
				Inception:   r.Uint32(),
				KeyTag:      k.KeyTag(),
				SignerName:  k.Hdr.Name,
				Signature:   base64.StdEncoding.EncodeToString(sigBytes),
			}
			if r.Intn(2) == 0 {
				tmpl.OrigTtl = r.Uint32()
			}
			switch r.Intn(10) {
			case 0:
				tmpl.Algorithm = algs[r.Intn(len(algs))]
			case 1:
				tmpl.KeyTag = 0
			case 2:
				b := []byte(tmpl.SignerName)
				flipCase(r, b)
				tmpl.SignerName = string(b)
			}
			m := new(dns.Msg)
			m.Answer = rrset
			m.Ns = []dns.RR{tmpl}
			wire, err := m.Pack()
			if err != nil {
				skipped["miekg does not pack"]++
				continue
			}
			back := new(dns.Msg)
			if back.Unpack(wire) != nil {
				skipped["miekg does not unpack"]++
				continue
			}
			if again, err := back.Pack(); err != nil || !bytes.Equal(again, wire) {
				skipped["miekg does not round-trip"]++
				continue
			}
			cases = append(cases, signCase{wire, seed, what})
		}
	}
	// The RFC 8080 section 6 examples, signed from their private keys.
	for _, ex := range [][2]string{
		{"ODIyNjAzODQ2MjgwODAxMjI2NDUxOTAyMDQxNDIyNjI=", "3613"},
		{"DSSF3o0s0f+ElWzj9E/Osxw8hLpk55chkmx0LYN5WiY=", "35217"},
	} {
		seed, _ := base64.StdEncoding.DecodeString(ex[0])
		mx, _ := dns.NewRR("example.com. 3600 IN MX 10 mail.example.com.")
		tmpl, _ := dns.NewRR("example.com. 3600 IN RRSIG MX 15 2 0 1440021600 1438207200 " + ex[1] + " example.com. AA==")
		m := new(dns.Msg)
		m.Answer = []dns.RR{mx}
		m.Ns = []dns.RR{tmpl}
		wire, err := m.Pack()
		if err != nil {
			panic(err)
		}
		cases = append(cases, signCase{wire, seed, "example"})
	}
	return cases, skipped
}

// anyLabelled is whether a record of rrset is not owned by the root.
func anyLabelled(rrset []dns.RR) bool {
	for _, rr := range rrset {
		if dns.CountLabel(rr.Header().Name) > 0 {
			return true
		}
	}
	return false
}

// safeSign is miekg's Sign, with its panic on an empty RRset reported.
func safeSign(sig *dns.RRSIG, k ed25519.PrivateKey, rrset []dns.RR) (err error, panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	return sig.Sign(k, rrset), false
}

// TestSign signs random RRsets with Blood and miekg from the same Ed25519
// seeds and compares the outcome and every RRSIG field, the signature byte
// for byte (Ed25519 is deterministic); Blood's signatures over an RRset
// then verify in miekg.
func TestSign(t *testing.T) { testSign(t, 41) }

func testSign(t *testing.T, seed int64) {
	cases, skipped := signCorpus(rand.New(rand.NewSource(seed)))
	var in bytes.Buffer
	for _, c := range cases {
		fmt.Fprintf(&in, "%x\t%x\n", c.wire, c.seed)
	}
	cmd := oracle(t, "sign")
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
		got, gotFields, ok := strings.Cut(rows[i], "\t")
		if !ok {
			t.Errorf("%v: row %q", m, rows[i])
			continue
		}
		tmpl := m.Ns[0].(*dns.RRSIG)
		sig := dns.Copy(tmpl).(*dns.RRSIG)
		priv := ed25519.NewKeyFromSeed(c.seed)
		err, panicked := safeSign(sig, priv, m.Answer)
		want := signOutcome(err)
		wantFields := rrsigFields(sig)
		switch {
		case panicked:
			// miekg indexes the empty RRset; Blood fails before
			// touching the RRSIG (an API.md divergence).
			if got != dns.ErrRRset.Error() || gotFields != rrsigFields(tmpl) || len(m.Answer) != 0 {
				t.Errorf("%v: miekg panics, Blood %s %s", m, got, gotFields)
			}
			counts["empty rrset"]++
		case got == unsupportedSigning && miekgSignsUnsupported(tmpl.Algorithm, want):
			// miekg tries the Ed25519 key with the RSA or ECDSA
			// algorithm (signing Ed25519ph for RSASHA512, refusing the
			// other hashes); Blood does not sign them (README scope).
			// The RRSIG is filled first all the same.
			if withoutSignature(gotFields) != withoutSignature(wantFields) || !strings.HasSuffix(rrsigFields(tmpl), gotFields[strings.LastIndex(gotFields, "\t"):]) {
				t.Errorf("%v: unsupported: want %s\n got %s", m, wantFields, gotFields)
			}
			counts["unsupported "+want]++
		case strings.HasPrefix(want, "pack ") && strings.HasPrefix(got, "pack ") && sig.Labels == 0 && anyLabelled(m.Answer):
			// `*.` (or `.` in a mixed set) keeps no labels, and the
			// wildcard `*..` of a record with labels does not pack:
			// miekg's `bad rdata`, Blood's dns.Error.
			if gotFields != wantFields {
				t.Errorf("%v: pack: want %s\n got %s", m, wantFields, gotFields)
			}
			counts["pack"]++
		case got != want || gotFields != wantFields:
			t.Errorf("%s: %v\n want %s %s\n  got %s %s", c.what, m, want, wantFields, got, gotFields)
		case want == "ok" && dns.IsRRset(m.Answer):
			k := &dns.DNSKEY{
				Hdr:       dns.RR_Header{Name: sig.SignerName, Rrtype: dns.TypeDNSKEY, Class: sig.Hdr.Class, Ttl: 3600},
				Flags:     257,
				Protocol:  3,
				Algorithm: dns.ED25519,
				PublicKey: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)),
			}
			if k.KeyTag() != sig.KeyTag {
				counts[c.what+" ok, other tag"]++
				break
			}
			if err := sig.Verify(k, m.Answer); err != nil {
				t.Errorf("%v: Blood's %v does not verify in miekg: %v", m, sig, err)
			}
			counts[c.what+" verified"]++
		default:
			counts[c.what+" "+want]++
		}
	}
	for what, n := range skipped {
		t.Logf("skipped %d: %s", n, what)
	}
	t.Logf("%d cases: %v", len(cases), counts)
}

// keyNames are spellings of the private-key file keys: miekg lower-cases
// them with strings.ToLower, which maps U+212A to k and U+0130 to i.
var keyNames = map[string][]string{
	"private-key-format": {"Private-key-format", "PRIVATE-KEY-FORMAT", "private-key-format", "Private-\u212Aey-format", "Pr\u0130vate-key-format", "Private-key-formats", "Private key format"},
	"algorithm":          {"Algorithm", "ALGORITHM", "algorithm", "Algor\u0130thm", "Algo"},
	"privatekey":         {"PrivateKey", "PRIVATEKEY", "privatekey", "Private\u212Aey", "Pr\u0130vateKey", "Private-Key"},
}

func pick(r *rand.Rand, s []string) string { return s[r.Intn(len(s))] }

// privateKeyFile is a BIND private-key file from r: mostly miekg's own
// PrivateKeyString, otherwise lines of other spellings, values and order,
// comments and stray lines, then now and then bytes changed for the
// lexer's specials (`:`, `;`, newlines) and invalid UTF-8.
func privateKeyFile(r *rand.Rand) []byte {
	seed := make([]byte, ed25519.SeedSize)
	r.Read(seed)
	b64 := base64.StdEncoding.EncodeToString(seed)
	if r.Intn(4) == 0 {
		k := &dns.DNSKEY{Algorithm: []uint8{15, 15, 8, 13, 99}[r.Intn(5)]}
		text := k.PrivateKeyString(ed25519.NewKeyFromSeed(seed))
		// Half of these have the seed's base64 damaged, so a valid
		// header reaches the decoder.
		if r.Intn(2) == 0 {
			text = strings.Replace(text, b64, corruptSeed(r, seed, b64), 1)
		}
		return []byte(text)
	}
	sep := []string{": ", ":\t", ":", ":\n", ": \n", " : "}
	var lines []string
	if r.Intn(8) != 0 {
		lines = append(lines, pick(r, keyNames["private-key-format"])+pick(r, sep[:2])+pick(r, []string{"v1.3", "v1.3", "v1.2", "v1.4", "v1.3 ", "V1.3", "", "v1.3 ; c"}))
	}
	if r.Intn(8) != 0 {
		lines = append(lines, pick(r, keyNames["algorithm"])+pick(r, sep[:2])+pick(r, []string{"15 (ED25519)", "15", "015", "+15", "256", "271", " 15", "15\t(ED25519)", "15(ED25519)", "", "8 (RSASHA256)", "5", "7", "10", "13", "14", "1", "3", "16", "99", "-1"}))
	}
	if r.Intn(8) != 0 {
		v := b64
		if r.Intn(10) < 8 {
			v = corruptSeed(r, seed, b64)
		}
		lines = append(lines, pick(r, keyNames["privatekey"])+pick(r, sep)+v)
	}
	for n := r.Intn(3); n > 0; n-- {
		lines = append(lines, pick(r, []string{"; comment", "Created: 20200101000000", "bogus line", "", ": orphan", "PrivateKey: AAAA", "Publish: 1", "x:y:z", ";", "Activate:"}))
	}
	r.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
	text := strings.Join(lines, pick(r, []string{"\n", "\n", "\n", "\r\n", "\n\n"}))
	if r.Intn(2) == 0 {
		text += "\n"
	}
	b := []byte(text)
	for n := r.Intn(4) * r.Intn(2); n > 0; n-- {
		p := r.Intn(len(b) + 1)
		ins := []byte(pick(r, []string{":", ";", "\n", "\r", " ", "\xff", "\xc4\xb0", "\xe2\x84\xaa", "\xc4", string(rune('a' + r.Intn(26)))}))
		switch r.Intn(3) {
		case 0:
			b = append(b[:p:p], append(ins, b[p:]...)...)
		case 1:
			if p < len(b) {
				b = append(b[:p:p], b[p+1:]...)
			}
		default:
			if p < len(b) {
				b[p] = ins[0]
			}
		}
	}
	return b
}

// fileIsRSAOrECDSA is whether miekg's ReadPrivateKey takes file as an RSA
// or ECDSA key: a v1.2 or v1.3 file whose Algorithm (up to a space) is 5,
// 7, 8, 10, 13 or 14. The fields are read as miekg's parseKey and klexer
// read them; a file they reject is not one.
func fileIsRSAOrECDSA(file []byte) bool {
	m, ok := keyFields(file)
	if !ok || (m["private-key-format"] != "v1.2" && m["private-key-format"] != "v1.3") {
		return false
	}
	alg, _, _ := strings.Cut(m["algorithm"], " ")
	n, err := strconv.ParseUint(alg, 10, 8)
	return err == nil && isRSAOrECDSA(uint8(n))
}

// keyFields is miekg's parseKey of file, its klexer rewritten: the
// lower-cased keys and their values (the last of a key winning), or false
// for a value before any key ("no private key seen").
func keyFields(file []byte) (map[string]string, bool) {
	m := map[string]string{}
	var key, cur []byte
	keyMode, comment, skip := true, false, false
	value := func() bool {
		if len(key) == 0 {
			return false
		}
		m[strings.ToLower(string(key))] = string(cur)
		key, cur, comment = nil, nil, false
		return true
	}
	for _, x := range file {
		if skip {
			skip = false
			continue
		}
		switch {
		case x == ':':
			if comment || !keyMode {
				continue
			}
			keyMode, skip, comment = false, true, false
			key, cur = cur, nil
		case x == ';':
			comment = true
		case x == '\n':
			comment = false
			if keyMode && len(cur) == 0 {
				continue
			}
			keyMode = true
			if !value() {
				return nil, false
			}
		case !comment:
			cur = append(cur, x)
		}
	}
	if len(cur) > 0 && !value() {
		return nil, false
	}
	return m, true
}

// corruptSeed is b64, the base64 of seed, damaged: the base64 of too few
// or too many octets, cut, with stray or invalid characters put in, or
// without its padding.
func corruptSeed(r *rand.Rand, seed []byte, b64 string) string {
	switch r.Intn(8) {
	case 0:
		return base64.StdEncoding.EncodeToString(seed[:r.Intn(32)])
	case 1:
		return base64.StdEncoding.EncodeToString(append(seed[:32:32], byte(r.Intn(256))))
	case 2:
		return b64[:r.Intn(len(b64))]
	case 7:
		return strings.TrimRight(b64, "=")
	}
	v := b64
	for n := 1 + r.Intn(2); n > 0; n-- {
		p := r.Intn(len(v) + 1)
		v = v[:p] + pick(r, []string{"\r", "!", " ", "=", "==", "-", "_", "\r\r", "\t", "\xff", "A", "AA", "AAA"}) + v[p:]
	}
	return v
}

// lossyUTF8 is b with each maximal subpart of an invalid sequence (the
// lead byte and the continuation bytes it allows) replaced by U+FFFD, as
// Unicode recommends and Blood's into_str_lossy does.
func lossyUTF8(b []byte) string {
	var out strings.Builder
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r != utf8.RuneError || size > 1 {
			out.Write(b[:size])
			b = b[size:]
			continue
		}
		need, lo, hi := 0, byte(0x80), byte(0xbf)
		switch c := b[0]; {
		case c >= 0xc2 && c <= 0xdf:
			need = 1
		case c == 0xe0:
			need, lo = 2, 0xa0
		case c == 0xed:
			need, hi = 2, 0x9f
		case c >= 0xe1 && c <= 0xef:
			need = 2
		case c == 0xf0:
			need, lo = 3, 0x90
		case c == 0xf4:
			need, hi = 3, 0x8f
		case c >= 0xf1 && c <= 0xf3:
			need = 3
		}
		k := 1
		for k <= need && k < len(b) && b[k] >= lo && b[k] <= hi {
			lo, hi = 0x80, 0xbf
			k++
		}
		out.WriteRune(utf8.RuneError)
		b = b[k:]
	}
	return out.String()
}

// lossyToken is miekg's `no private key seen` error text want with its
// token as Blood shows it (lossyUTF8). It is want if the token is UTF-8.
func lossyToken(want string) string {
	const pre, post = "no private key seen: ", " at line: "
	i, j := strings.Index(want, pre), strings.LastIndex(want, post)
	if i < 0 || j < i {
		return want
	}
	tok, err := strconv.Unquote(want[i+len(pre) : j])
	if err != nil || utf8.ValidString(tok) {
		return want
	}
	return want[:i+len(pre)] + strconv.QuoteToASCII(lossyUTF8([]byte(tok))) + want[j:]
}

// safeReadPrivateKey is miekg's NewPrivateKey ("new") or ReadPrivateKey.
func safeReadPrivateKey(mode string, k *dns.DNSKEY, file []byte) (p interface{}, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("panic %v", v)
		}
	}()
	if mode == "new" {
		return k.NewPrivateKey(string(file))
	}
	return k.ReadPrivateKey(bytes.NewReader(file), "f.private")
}

// TestPrivateKey reads random BIND private-key files with Blood and miekg
// and compares the seed or the error, and Blood's private_key_string of
// what it read with miekg's PrivateKeyString.
func TestPrivateKey(t *testing.T) { testPrivateKey(t, 43) }

func testPrivateKey(t *testing.T, seed int64) {
	r := rand.New(rand.NewSource(seed))
	type keyCase struct {
		mode string
		alg  uint8
		file []byte
	}
	var cases []keyCase
	for i := 0; i < 4000; i++ {
		file := privateKeyFile(r)
		mode := "read"
		// new_private_key takes a Blood str, which is valid UTF-8.
		if r.Intn(2) == 0 && utf8.Valid(file) {
			mode = "new"
		}
		cases = append(cases, keyCase{mode, []uint8{15, 15, 8, 13, 0, 99}[r.Intn(6)], file})
	}
	var in bytes.Buffer
	for _, c := range cases {
		fmt.Fprintf(&in, "%s\t%d\t%x\n", c.mode, c.alg, c.file)
	}
	cmd := oracle(t, "privkey")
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
		k := &dns.DNSKEY{Flags: 257, Protocol: 3, Algorithm: c.alg}
		p, err := safeReadPrivateKey(c.mode, k, c.file)
		got := rows[i]
		var want string
		switch pk := p.(type) {
		case ed25519.PrivateKey:
			if err == nil && pk != nil {
				want = fmt.Sprintf("ok\t%x\t%x", pk.Seed(), k.PrivateKeyString(pk))
			}
		case *rsa.PrivateKey, *ecdsa.PrivateKey:
			if err == nil {
				want = "RSA or ECDSA key"
			}
		}
		if want == "" && err != nil {
			want = err.Error()
		}
		var b64 base64.CorruptInputError
		switch {
		case want == "" && got == dns.ErrPrivKey.Error():
			// miekg returns no key and no error for a file without
			// PrivateKey; Blood fails (an API.md divergence).
			counts["no PrivateKey"]++
		case got == unsupportedSigning && fileIsRSAOrECDSA(c.file) && (want == "RSA or ECDSA key" || want == dns.ErrKey.Error() || errors.As(err, &b64)):
			// An RSA or ECDSA file: miekg reads it (its RSA keys want
			// the DNSKEY's public key, which these have not: ErrKey)
			// unless a field is not base64; Blood refuses it (API.md
			// scope).
			counts["unsupported"]++
		case got != want && got == lossyToken(want):
			// A token that is not UTF-8 (a stray byte, or the rest of
			// a rune whose first byte followed a colon) is shown
			// lossily in Blood, with QuoteToASCII's \x escapes in
			// miekg.
			counts["invalid UTF-8 token"]++
		case got != want:
			t.Errorf("%s %d %q:\n want %s\n  got %s", c.mode, c.alg, c.file, want, got)
		case strings.HasPrefix(want, "ok"):
			counts[c.mode+" ok"]++
		case strings.Contains(want, "no private key seen"):
			counts[c.mode+" no private key seen"]++
		case strings.HasPrefix(want, "illegal base64"):
			counts[c.mode+" base64"]++
		default:
			counts[c.mode+" "+want]++
		}
	}
	t.Logf("%d cases: %v", len(cases), counts)
}

// TestGenerate generates keys with Blood and checks miekg's outcome for
// the algorithm and size; Blood's new Ed25519 keys read back in miekg,
// their public key the DNSKEY's, and they sign what miekg verifies.
func TestGenerate(t *testing.T) {
	type genCase struct {
		alg  uint8
		bits int
	}
	cases := []genCase{
		{15, 256}, {15, 255}, {15, 257}, {15, 0}, {15, 384},
		{8, 511}, {8, 512}, {8, 1024}, {8, 4097}, {5, 512}, {7, 512}, {7, 4097}, {1, 512},
		{10, 1023}, {10, 1024}, {10, 4097}, {13, 256}, {13, 384}, {14, 384}, {14, 256},
		{0, 256}, {3, 1024}, {6, 1024}, {16, 456}, {99, 256},
	}
	for i := 0; i < 20; i++ {
		cases = append(cases, genCase{15, 256})
	}
	var in bytes.Buffer
	for _, c := range cases {
		fmt.Fprintf(&in, "%d\t%d\n", c.alg, c.bits)
	}
	cmd := oracle(t, "generate")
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
	seen := map[string]bool{}
	for i, c := range cases {
		k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600}, Flags: 257, Protocol: 3, Algorithm: c.alg}
		_, err := k.Generate(c.bits)
		want := signOutcome(err)
		got := rows[i]
		if strings.HasPrefix(want, "pack ") {
			want = err.Error()
		}
		switch {
		case want == "ok" && got == unsupportedSigning && isRSAOrECDSA(c.alg):
			counts["unsupported"]++
			continue
		case want == "ok" && strings.HasPrefix(got, "ok\t"):
		case got != want:
			t.Errorf("%d %d: want %s got %s", c.alg, c.bits, want, got)
			continue
		default:
			counts[want]++
			continue
		}
		f := strings.Split(got, "\t")
		if len(f) != 3 {
			t.Fatalf("row %q", got)
		}
		text, err := hex.DecodeString(f[2])
		if err != nil {
			t.Fatal(err)
		}
		if seen[f[1]] {
			t.Errorf("key %s generated twice", f[1])
		}
		seen[f[1]] = true
		bk := &dns.DNSKEY{Hdr: k.Hdr, Flags: 257, Protocol: 3, Algorithm: c.alg, PublicKey: f[1]}
		p, err := bk.NewPrivateKey(string(text))
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		priv := p.(ed25519.PrivateKey)
		if pub := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)); pub != f[1] {
			t.Errorf("public key %s, private key's %s", f[1], pub)
		}
		if s := bk.PrivateKeyString(priv); s != string(text) {
			t.Errorf("private key string %q, miekg %q", text, s)
		}
		a, _ := dns.NewRR("example. 60 IN A 192.0.2.1")
		sig := &dns.RRSIG{KeyTag: bk.KeyTag(), SignerName: "example.", Algorithm: dns.ED25519, Expiration: 2000000000, Inception: 1}
		if err := sig.Sign(priv, []dns.RR{a}); err != nil {
			t.Fatal(err)
		}
		if err := sig.Verify(bk, []dns.RR{a}); err != nil {
			t.Errorf("%v: %v", sig, err)
		}
		counts["ok"]++
	}
	t.Logf("%d cases: %v", len(cases), counts)
}
