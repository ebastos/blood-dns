package interop

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand"
	"net"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/miekg/dns"
)

// newRRCorpus is miekg's text for random records of the types Blood parses
// in presentation format, and RFC 3597 records of unassigned types.
// Cases 11 and 12 are the RFC 3597 ones.
func newRRCorpus(r *rand.Rand, n int) []string {
	randBytes := func(n int, alphabet string) []byte {
		b := make([]byte, n)
		for i := range b {
			if alphabet == "" {
				b[i] = byte(r.Intn(256))
			} else {
				b[i] = alphabet[r.Intn(len(alphabet))]
			}
		}
		return b
	}
	pool := []string{".", "example.org.", "WWW.Example.org.", "x\\.y.example.org.", "_sip._tcp.example.org.", "*.example.org."}
	name := func() string {
		if r.Intn(3) > 0 {
			return pool[r.Intn(len(pool))]
		}
		s := ""
		for n := 1 + r.Intn(3); n > 0; n-- {
			s += escapeBytes(randBytes(1+r.Intn(8), "ab.\\\" ;()@'\x00\x7f\xff-$#"), true) + "."
		}
		return s
	}
	classes := []uint16{dns.ClassINET, dns.ClassINET, dns.ClassCHAOS, dns.ClassHESIOD, dns.ClassNONE, dns.ClassANY, 77, 65535}
	hdr := func(t uint16) dns.RR_Header {
		ttl := r.Uint32()
		if r.Intn(2) == 0 {
			ttl = uint32(r.Intn(100000))
		}
		return dns.RR_Header{Name: name(), Rrtype: t, Class: classes[r.Intn(len(classes))], Ttl: ttl}
	}
	v6 := func() net.IP {
		ip := make(net.IP, 16)
		switch r.Intn(4) {
		case 0:
		case 1:
			copy(ip[12:], []byte{192, 0, 2, 1})
		default:
			for g := 0; g < 8; g++ {
				if r.Intn(2) == 0 {
					v := r.Intn(65536) >> (4 * r.Intn(4))
					ip[2*g], ip[2*g+1] = byte(v>>8), byte(v)
				}
			}
		}
		return ip
	}
	var out []string
	for len(out) < n {
		var rr dns.RR
		str := func(n int) string { return escapeBytes(randBytes(r.Intn(n), ""), false) }
		u8 := func() uint8 { return uint8(r.Intn(256)) }
		u16 := func() uint16 { return uint16(r.Intn(65536)) }
		cm := func() uint8 {
			if r.Intn(8) == 0 {
				return 0
			}
			return uint8(1+r.Intn(9))<<4 | uint8(r.Intn(10))
		}
		coord := func(max int) uint32 {
			if r.Intn(2) == 0 {
				return dns.LOC_EQUATOR + uint32(r.Intn(max*3600000+1))
			}
			return dns.LOC_EQUATOR - uint32(r.Intn(max*3600000+1))
		}
		switch r.Intn(44) {
		case 0:
			rr = &dns.A{Hdr: hdr(dns.TypeA), A: net.IP(randBytes(4, ""))}
		case 1:
			rr = &dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: v6()}
		case 2:
			rr = &dns.NS{Hdr: hdr(dns.TypeNS), Ns: name()}
		case 3:
			rr = &dns.CNAME{Hdr: hdr(dns.TypeCNAME), Target: name()}
		case 4:
			rr = &dns.PTR{Hdr: hdr(dns.TypePTR), Ptr: name()}
		case 5:
			rr = &dns.DNAME{Hdr: hdr(dns.TypeDNAME), Target: name()}
		case 6:
			rr = &dns.MX{Hdr: hdr(dns.TypeMX), Preference: uint16(r.Intn(65536)), Mx: name()}
		case 7:
			rr = &dns.SOA{Hdr: hdr(dns.TypeSOA), Ns: name(), Mbox: name(), Serial: r.Uint32(), Refresh: r.Uint32(), Retry: uint32(r.Intn(9999)), Expire: r.Uint32(), Minttl: r.Uint32()}
		case 8:
			var chunks []string
			for n := r.Intn(4); n > 0; n-- {
				chunks = append(chunks, escapeBytes(randBytes(r.Intn(40), ""), false))
			}
			rr = &dns.TXT{Hdr: hdr(dns.TypeTXT), Txt: chunks}
		case 13, 14, 15:
			var chunks []string
			for n := r.Intn(3); n > 0; n-- {
				chunks = append(chunks, escapeBytes(randBytes(r.Intn(20), ""), false))
			}
			switch r.Intn(3) {
			case 0:
				rr = &dns.SPF{Hdr: hdr(dns.TypeSPF), Txt: chunks}
			case 1:
				rr = &dns.AVC{Hdr: hdr(dns.TypeAVC), Txt: chunks}
			default:
				rr = &dns.NINFO{Hdr: hdr(dns.TypeNINFO), ZSData: chunks}
			}
		case 9:
			rr = &dns.SRV{Hdr: hdr(dns.TypeSRV), Priority: uint16(r.Intn(65536)), Weight: uint16(r.Intn(65536)), Port: uint16(r.Intn(65536)), Target: name()}
		case 10:
			// miekg prints the value with sprintTxtOctet, which leaves a
			// backslash as it is, so values here have none.
			rr = &dns.CAA{Hdr: hdr(dns.TypeCAA), Flag: uint8(r.Intn(256)), Tag: string(randBytes(1+r.Intn(9), "issuewildIODEF0129")),
				Value: string(randBytes(r.Intn(24), "ab;.0129 :/=\"\x01\x7f\xfe"))}
		case 16:
			rr = &dns.HINFO{Hdr: hdr(dns.TypeHINFO), Cpu: str(20), Os: str(20)}
		case 17:
			rr = &dns.RP{Hdr: hdr(dns.TypeRP), Mbox: name(), Txt: name()}
		case 18:
			rr = &dns.AFSDB{Hdr: hdr(dns.TypeAFSDB), Subtype: u16(), Hostname: name()}
		case 19:
			rr = &dns.SSHFP{Hdr: hdr(dns.TypeSSHFP), Algorithm: u8(), Type: u8(), FingerPrint: hex.EncodeToString(randBytes(r.Intn(33), ""))}
		case 20:
			rr = &dns.TLSA{Hdr: hdr(dns.TypeTLSA), Usage: u8(), Selector: u8(), MatchingType: u8(), Certificate: hex.EncodeToString(randBytes(r.Intn(40), ""))}
		case 21:
			rr = &dns.SMIMEA{Hdr: hdr(dns.TypeSMIMEA), Usage: u8(), Selector: u8(), MatchingType: u8(), Certificate: hex.EncodeToString(randBytes(r.Intn(140), ""))}
		case 22:
			rr = &dns.OPENPGPKEY{Hdr: hdr(dns.TypeOPENPGPKEY), PublicKey: base64.StdEncoding.EncodeToString(randBytes(1+r.Intn(40), ""))}
		case 23:
			// As for CAA, miekg prints the target with sprintTxtOctet,
			// so targets here have no backslash.
			target := strings.ReplaceAll(string(randBytes(r.Intn(40), "")), "\\", "")
			rr = &dns.URI{Hdr: hdr(dns.TypeURI), Priority: u16(), Weight: u16(), Target: escapeBytes([]byte(target), false)}
		case 24:
			rr = &dns.NAPTR{Hdr: hdr(dns.TypeNAPTR), Order: u16(), Preference: u16(), Flags: str(4), Service: str(12), Regexp: str(30), Replacement: name()}
		case 25:
			types := []uint16{1, 2, 3, 4, 5, 6, 7, 8, 253, 254, 0, 9, 65535}
			algs := []uint8{1, 2, 3, 5, 8, 13, 15, 16, 252, 253, 254, 0, 4, 200}
			rr = &dns.CERT{Hdr: hdr(dns.TypeCERT), Type: types[r.Intn(len(types))], KeyTag: u16(), Algorithm: algs[r.Intn(len(algs))],
				Certificate: base64.StdEncoding.EncodeToString(randBytes(1+r.Intn(40), ""))}
		case 26, 27:
			rr = &dns.LOC{Hdr: hdr(dns.TypeLOC), Size: cm(), HorizPre: cm(), VertPre: cm(), Latitude: coord(90), Longitude: coord(180), Altitude: r.Uint32()}
		case 28, 29:
			svcb := dns.SVCB{Hdr: hdr(dns.TypeSVCB), Priority: u16(), Target: name()}
			if r.Intn(4) == 0 {
				svcb.Priority = 0
			}
			for n := r.Intn(5); n > 0; n-- {
				svcb.Value = append(svcb.Value, svcParam(r, randBytes, v6))
			}
			if r.Intn(2) == 0 {
				svcb.Hdr.Rrtype = dns.TypeHTTPS
				rr = &dns.HTTPS{SVCB: svcb}
			} else {
				rr = &svcb
			}
		case 30:
			ds := dns.DS{Hdr: hdr(dns.TypeDS), KeyTag: u16(), Algorithm: u8(), DigestType: u8(), Digest: hex.EncodeToString(randBytes(r.Intn(48), ""))}
			switch r.Intn(4) {
			case 0:
				rr = &ds
			case 1:
				ds.Hdr.Rrtype = dns.TypeCDS
				rr = &dns.CDS{DS: ds}
			case 2:
				ds.Hdr.Rrtype = dns.TypeDLV
				rr = &dns.DLV{DS: ds}
			default:
				rr = &dns.TA{Hdr: hdr(dns.TypeTA), KeyTag: ds.KeyTag, Algorithm: ds.Algorithm, DigestType: ds.DigestType, Digest: strings.ToUpper(ds.Digest)}
			}
		case 31:
			k := dns.DNSKEY{Hdr: hdr(dns.TypeDNSKEY), Flags: u16(), Protocol: u8(), Algorithm: u8(), PublicKey: base64.StdEncoding.EncodeToString(randBytes(r.Intn(60), ""))}
			switch r.Intn(4) {
			case 0:
				rr = &k
			case 1:
				k.Hdr.Rrtype = dns.TypeCDNSKEY
				rr = &dns.CDNSKEY{DNSKEY: k}
			case 2:
				k.Hdr.Rrtype = dns.TypeKEY
				rr = &dns.KEY{DNSKEY: k}
			default:
				rr = &dns.RKEY{Hdr: hdr(dns.TypeRKEY), Flags: k.Flags, Protocol: k.Protocol, Algorithm: k.Algorithm, PublicKey: k.PublicKey}
			}
		case 32:
			sig := dns.RRSIG{Hdr: hdr(dns.TypeRRSIG), TypeCovered: bitmapTypes[r.Intn(len(bitmapTypes))], Algorithm: u8(), Labels: u8(), OrigTtl: r.Uint32(),
				Expiration: r.Uint32(), Inception: r.Uint32(), KeyTag: u16(), SignerName: name(), Signature: base64.StdEncoding.EncodeToString(randBytes(r.Intn(60), ""))}
			if r.Intn(2) == 0 {
				rr = &sig
			} else {
				sig.Hdr.Rrtype = dns.TypeSIG
				rr = &dns.SIG{RRSIG: sig}
			}
		case 33:
			rr = &dns.NSEC{Hdr: hdr(dns.TypeNSEC), NextDomain: name(), TypeBitMap: typeList(r)}
		case 34:
			n := dns.NSEC3{Hdr: hdr(dns.TypeNSEC3), Hash: u8(), Flags: u8(), Iterations: u16(), HashLength: 20, TypeBitMap: typeList(r)}
			if salt := randBytes(r.Intn(12), ""); len(salt) > 0 {
				n.SaltLength, n.Salt = uint8(len(salt)), hex.EncodeToString(salt)
			}
			hashed := randBytes(20, "")
			if r.Intn(6) == 0 {
				hashed = randBytes(1+r.Intn(30), "")
			}
			n.NextDomain = base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(hashed)
			if r.Intn(4) == 0 {
				n.NextDomain = strings.ToLower(n.NextDomain)
			}
			rr = &n
		case 35:
			p := dns.NSEC3PARAM{Hdr: hdr(dns.TypeNSEC3PARAM), Hash: u8(), Flags: u8(), Iterations: u16()}
			if salt := randBytes(r.Intn(12), ""); len(salt) > 0 {
				p.SaltLength, p.Salt = uint8(len(salt)), hex.EncodeToString(salt)
			}
			rr = &p
		case 36:
			rr = &dns.CSYNC{Hdr: hdr(dns.TypeCSYNC), Serial: r.Uint32(), Flags: u16(), TypeBitMap: typeList(r)}
		case 37:
			rr = &dns.ZONEMD{Hdr: hdr(dns.TypeZONEMD), Serial: r.Uint32(), Scheme: u8(), Hash: u8(), Digest: hex.EncodeToString(randBytes(r.Intn(64), ""))}
		case 38:
			switch r.Intn(8) {
			case 0:
				rr = &dns.MB{Hdr: hdr(dns.TypeMB), Mb: name()}
			case 1:
				rr = &dns.MD{Hdr: hdr(dns.TypeMD), Md: name()}
			case 2:
				rr = &dns.MF{Hdr: hdr(dns.TypeMF), Mf: name()}
			case 3:
				rr = &dns.MG{Hdr: hdr(dns.TypeMG), Mg: name()}
			case 4:
				rr = &dns.MR{Hdr: hdr(dns.TypeMR), Mr: name()}
			case 5:
				rr = &dns.NSAPPTR{Hdr: hdr(dns.TypeNSAPPTR), Ptr: name()}
			case 6:
				rr = &dns.MINFO{Hdr: hdr(dns.TypeMINFO), Rmail: name(), Email: name()}
			default:
				rr = &dns.TALINK{Hdr: hdr(dns.TypeTALINK), PreviousName: name(), NextName: name()}
			}
		case 39:
			switch r.Intn(4) {
			case 0:
				rr = &dns.KX{Hdr: hdr(dns.TypeKX), Preference: u16(), Exchanger: name()}
			case 1:
				rr = &dns.RT{Hdr: hdr(dns.TypeRT), Preference: u16(), Host: name()}
			case 2:
				rr = &dns.LP{Hdr: hdr(dns.TypeLP), Preference: u16(), Fqdn: name()}
			default:
				rr = &dns.PX{Hdr: hdr(dns.TypePX), Preference: u16(), Map822: name(), Mapx400: name()}
			}
		case 40:
			switch r.Intn(7) {
			case 0:
				rr = &dns.L32{Hdr: hdr(dns.TypeL32), Preference: u16(), Locator32: net.IP(randBytes(4, ""))}
			case 1:
				rr = &dns.L64{Hdr: hdr(dns.TypeL64), Preference: u16(), Locator64: r.Uint64()}
			case 2:
				rr = &dns.NID{Hdr: hdr(dns.TypeNID), Preference: u16(), NodeID: r.Uint64()}
			case 3:
				rr = &dns.EUI48{Hdr: hdr(dns.TypeEUI48), Address: r.Uint64() >> 16}
			case 4:
				rr = &dns.EUI64{Hdr: hdr(dns.TypeEUI64), Address: r.Uint64()}
			case 5:
				rr = &dns.UID{Hdr: hdr(dns.TypeUID), Uid: r.Uint32()}
			default:
				rr = &dns.GID{Hdr: hdr(dns.TypeGID), Gid: r.Uint32()}
			}
		case 41:
			float := func() string {
				return strconv.FormatFloat((r.Float64()-0.5)*float64(r.Intn(1000)), 'f', r.Intn(6), 64)
			}
			switch r.Intn(6) {
			case 0:
				// One token: blanks and quotes escaped.
				rr = &dns.X25{Hdr: hdr(dns.TypeX25), PSDNAddress: escapeBytes(randBytes(1+r.Intn(15), "0123456789a\\\"\x01\xff"), true)}
			case 1:
				rr = &dns.UINFO{Hdr: hdr(dns.TypeUINFO), Uinfo: str(30)}
			case 2:
				rr = &dns.GPOS{Hdr: hdr(dns.TypeGPOS), Longitude: float(), Latitude: float(), Altitude: float()}
			case 3:
				rr = &dns.EID{Hdr: hdr(dns.TypeEID), Endpoint: strings.ToUpper(hex.EncodeToString(randBytes(1+r.Intn(20), "")))}
			case 4:
				rr = &dns.NIMLOC{Hdr: hdr(dns.TypeNIMLOC), Locator: strings.ToUpper(hex.EncodeToString(randBytes(1+r.Intn(20), "")))}
			default:
				rr = &dns.DHCID{Hdr: hdr(dns.TypeDHCID), Digest: base64.StdEncoding.EncodeToString(randBytes(1+r.Intn(40), ""))}
			}
		case 42:
			if r.Intn(2) == 0 {
				apl := &dns.APL{Hdr: hdr(dns.TypeAPL)}
				for n := 1 + r.Intn(3); n > 0; n-- {
					var ip net.IP
					if r.Intn(2) == 0 {
						ip = net.IP(randBytes(4, ""))
					} else {
						ip = v6()
					}
					bits := 8 * len(ip)
					mask := net.CIDRMask(r.Intn(bits+1), bits)
					apl.Prefixes = append(apl.Prefixes, dns.APLPrefix{Negation: r.Intn(2) == 0, Network: net.IPNet{IP: ip.Mask(mask), Mask: mask}})
				}
				rr = apl
			} else {
				hit := randBytes(1+r.Intn(20), "")
				key := randBytes(1+r.Intn(40), "")
				hip := &dns.HIP{Hdr: hdr(dns.TypeHIP), PublicKeyAlgorithm: u8(), HitLength: uint8(len(hit)), Hit: hex.EncodeToString(hit),
					PublicKeyLength: uint16(len(key)), PublicKey: base64.StdEncoding.EncodeToString(key)}
				for n := r.Intn(3); n > 0; n-- {
					hip.RendezvousServers = append(hip.RendezvousServers, name())
				}
				rr = hip
			}
		case 43:
			gateway := func(t uint8) (net.IP, string) {
				switch t {
				case 1:
					return net.IP(randBytes(4, "")), ""
				case 2:
					ip := v6()
					if ip.To4() != nil {
						ip[0] = 0x20
					}
					return ip, ""
				case 3:
					return nil, name()
				}
				return nil, ""
			}
			types := []uint8{0, 1, 2, 3, 0, 1, 2, 3, 4, 200}
			switch r.Intn(3) {
			case 0:
				k := &dns.IPSECKEY{Hdr: hdr(dns.TypeIPSECKEY), Precedence: u8(), GatewayType: types[r.Intn(len(types))], Algorithm: u8(),
					PublicKey: base64.StdEncoding.EncodeToString(randBytes(r.Intn(40), ""))}
				k.GatewayAddr, k.GatewayHost = gateway(k.GatewayType)
				rr = k
			case 1:
				a := &dns.AMTRELAY{Hdr: hdr(dns.TypeAMTRELAY), Precedence: u8(), GatewayType: types[r.Intn(8)]}
				a.GatewayAddr, a.GatewayHost = gateway(a.GatewayType)
				if a.GatewayType == 0 && r.Intn(2) == 0 {
					a.GatewayType = 0x80
				}
				rr = a
			default:
				// TKEY prints as a comment, so its text is built here.
				h := hdr(dns.TypeTKEY)
				key, other := randBytes(1+r.Intn(20), ""), randBytes(1+r.Intn(10), "")
				out = append(out, fmt.Sprintf("%s%s %d %x %d %x", h.String(), name(), len(key), key, len(other), other))
				continue
			}
		default:
			rr = &dns.RFC3597{Hdr: hdr(uint16(65280 + r.Intn(255))), Rdata: hex.EncodeToString(randBytes(r.Intn(30), ""))}
		}
		out = append(out, rr.String())
	}
	return out
}

// bitmapTypes are types for RRSIG's covered type and the type bitmaps:
// named ones, unnamed ones (TYPEnnn) and ones in later windows, but not
// 0 or 65535, whose names (None, Reserved) miekg does not read back.
var bitmapTypes = []uint16{1, 2, 5, 6, 15, 16, 28, 43, 46, 47, 48, 50, 51, 52, 64, 65, 99, 249, 255, 256, 257, 300, 1234, 32768, 32769, 65280, 65534, 54, 128}

// typeList is a random type bitmap, mostly in order (miekg refuses one
// whose types go back a window or an octet, at pack).
func typeList(r *rand.Rand) []uint16 {
	var types []uint16
	for n := r.Intn(6); n > 0; n-- {
		types = append(types, bitmapTypes[r.Intn(len(bitmapTypes))])
	}
	if r.Intn(5) > 0 {
		sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	}
	return types
}

// svcParam is a random SvcParam of any key, a repeat of another now and
// then (which miekg refuses at pack). Its text reads back in miekg: no
// empty hint list or ALPN ID, no reserved key in mandatory (each prints
// as nothing).
func svcParam(r *rand.Rand, randBytes func(int, string) []byte, v6 func() net.IP) dns.SVCBKeyValue {
	keys := []dns.SVCBKey{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 65534}
	switch r.Intn(9) {
	case 0:
		var codes []dns.SVCBKey
		for n := r.Intn(4); n > 0; n-- {
			codes = append(codes, keys[r.Intn(len(keys))])
		}
		return &dns.SVCBMandatory{Code: codes}
	case 1:
		var ids []string
		for n := r.Intn(4); n > 0; n-- {
			ids = append(ids, string(randBytes(1+r.Intn(8), "h2\\,\" ;\x00\xff")))
		}
		return &dns.SVCBAlpn{Alpn: ids}
	case 2:
		return &dns.SVCBNoDefaultAlpn{}
	case 3:
		return &dns.SVCBPort{Port: uint16(r.Intn(65536))}
	case 4:
		var hints []net.IP
		for n := 1 + r.Intn(3); n > 0; n-- {
			hints = append(hints, net.IP(randBytes(4, "")))
		}
		return &dns.SVCBIPv4Hint{Hint: hints}
	case 5:
		return &dns.SVCBECHConfig{ECH: randBytes(r.Intn(30), "")}
	case 6:
		var hints []net.IP
		for n := 1 + r.Intn(3); n > 0; n-- {
			hints = append(hints, v6())
		}
		return &dns.SVCBIPv6Hint{Hint: hints}
	case 7:
		return &dns.SVCBDoHPath{Template: string(randBytes(r.Intn(20), ""))}
	default:
		local := []dns.SVCBKey{8, 9, 100, 65000, 65534}
		return &dns.SVCBLocal{KeyCode: local[r.Intn(len(local))], Data: randBytes(r.Intn(20), "")}
	}
}

// newRREdges are hand-written strings for the header grammar, the lexer and
// each parser's errors.
var newRREdges = []string{
	"$TTL 300", "$TTL 300\na. A 1.2.3.4", "$TTL 1h\na. A 1.2.3.4", "$TTL x", "$TTL 300 junk", "$TTL", "$TTL\t( 300 )\na. A 1.2.3.4",
	"$ORIGIN example.\nwww A 1.2.3.4", "$ORIGIN example\n@ A 1.2.3.4", "$ORIGIN ..", "$ORIGIN a. b", "$ORIGIN ; c\nx A 1.2.3.4",
	"$INCLUDE no-such.zone", "$INCLUDE no-such.zone a.", "$INCLUDE /no/such.zone", "$INCLUDE", "$INCLUDE ;", "$FOO 1",
	"$ORIGIN example.\\\nwww A 1.2.3.4", "$ORIGIN example.\\\n; c", "$INCLUDE / /\\", "a. NSEC3 1 1 12 AB OU03F8 CNAME TKEY TA TYPE234 NS", "$GENERATE 1-2 a A 1.2.3.4", "$GENERATE", "a. 20 A 1.2.3.4\n$TTL 30\nb. A 1.2.3.4",
	"$GENERATE 1-3 g$ A 192.0.2.$", "$GENERATE 1-3 g$ A 192.0.2.1 ${q}", "$GENERATE 1-3 g$ A 192.0.2.${q}", "$TTL 5\n$GENERATE 1-2 g$ A 192.0.2.$",
	"$GENERATE 1-2 \\$GENERATE 1-2 x A 192.0.2.1", "$GENERATE 1-2 \\$INCLUDE x", "$GENERATE 1-2 \\$ORIGIN o\nx A 1.2.3.4", "$GENERATE 1-2 \\$TTL 5",
	"$GENERATE 0-3/2 ${1,3,x}.${-1,2,X} TXT \\x\\\\ \\$ $$ ${0,0,o}", "$GENERATE 5-7 a$ 60 CH TXT x ; c", "$GENERATE 1-2 a${1,2,n} A 1.2.3.4",
	"$GENERATE 1-2", "$GENERATE 1-2 ", "$GENERATE 3-1 a A 1.2.3.4", "$GENERATE 1-2/0 a A 1.2.3.4", "$GENERATE 1-2 ( a$ A\n 1.2.3.$ )", "$GENERATE 1-2 a$ TXT x\\",
	"$GENERATE 1-2 a${2147483646} A 1.2.3.4", "$GENERATE 0-10 a${9223372036854775802} TXT x", "$GENERATE 1-2 a$ A ( 1.2.3.4", "$GENERATE 1-3 a$ A 1.2.3.${254}",
	"a. DS 60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118", "a. DS 60485 rsasha1 1 2BB183AF5F22588179A53B0A98631FAD1A292118",
	"a. DS 60485 ſ 1 2B", "a. DS 60485 RSASHA256 1 2B ( 18 3A )", "a. DS 60485 x 1 2B", "a. DS 70000 5 1 2B", "a. DS 1 256 1 2B",
	"a. DS 1 5 256 2B", "a. DS 1 5 1 2G", "a. DS 1 5 1 2", "a. DS 1 5 1", "a. DS 1 5", "a. DS", "a. CDS 1 5 1 ab", "a. DLV x 5 1 ab",
	"a. TA 1 y 1 ab", "a. TA 1 5 1 abc", "a. DS 1 5 1 \"ab\"", "a. DNSKEY 257 3 8 AwEAAag=", "a. DNSKEY 257 3 RSASHA256 AwEAAag=",
	"a. DNSKEY 70000 3 8 AwEAAag=", "a. DNSKEY 1 300 8 AwEAAag=", "a. CDNSKEY 1 3 8 AwEA Aag=", "a. KEY 1 3 8 AwEA(", "a. KEY 1 3 8 ( AwEA\n Aag= )",
	"a. RKEY 1 3 8 AwE", "a. RKEY x 3 8 AwE", "a. DNSKEY 1 3 8", "a. RRSIG A 8 2 3600 20230101000000 20221201000000 12345 example. AwEAAag=",
	"a. RRSIG a rsasha256 2 3600 20230101000000 20221201000000 12345 example. AwEAAag=", "a. RRSIG A RSASHA256 2 3600 20230101000000 20221201000000 12345 example. AwEAAag=",
	"a. RRSIG TYPE65534 8 2 3600 1 2 3 example. AwEAAag=", "a. RRSIG type5 8 2 3600 1 2 3 example. AwEAAag=", "a. RRSIG TYPE 8 2 3600 1 2 3 example. AwEAAag=",
	"a. RRSIG FOO 8 2 3600 1 2 3 example. AwEAAag=", "a. RRSIG A 8 2 3600 4294967295 0 3 example. AwEAAag=", "a. RRSIG A 8 2 3600 4294967296 0 3 example. AwEAAag=",
	"a. RRSIG A 8 2 3600 99991231235959 19700101000000 3 example. AwEAAag=", "a. RRSIG A 8 2 3600 00000101000000 19691231235959 3 example. AwEAAag=",
	"a. RRSIG A 8 2 3600 21060207062816 21060207062815 3 example. AwEAAag=", "a. RRSIG A 8 2 3600 20240229000000 20230229000000 3 example. AwEAAag=",
	"a. RRSIG A 8 2 3600 20230101000000.5 20230101000000,123456789012 3 example. AwEAAag=", "a. RRSIG A 8 2 3600 20230101000000. 1 3 example. AwEAAag=",
	"a. RRSIG A 8 2 3600 20231301000000 1 3 example. AwEAAag=", "a. RRSIG A 8 2 3600 20230101240000 1 3 example. AwEAAag=", "a. RRSIG A 8 2 3600 20230101006000 1 3 example. AwEAAag=",
	"a. RRSIG A 8 2 3600 20230101000060 1 3 example. AwEAAag=", "a. RRSIG A 8 2 3600 2023010100000 1 3 example. AwEAAag=", "a. RRSIG A 8 2 3600 202301010000000 1 3 example. AwEAAag=",
	"a. RRSIG A 8 2 3600 1 x 3 example. AwEAAag=", "a. RRSIG A 8 2 3600 1 2 70000 example. AwEAAag=", "a. RRSIG A 8 2 3600 1 2 3 example AwEAAag=",
	"a. RRSIG A 8 2 3600 1 2 3 example.. AwEAAag=", "a. RRSIG A 8 2 3600 1 2 3 example. AwEAAa", "a. RRSIG A 8 300 3600 1 2 3 example. AwEAAag=",
	"a. RRSIG A 8 2 x 1 2 3 example. AwEAAag=", "a. SIG A 8 2 3600 1 2 3 example. AwEAAag=", "a. SIG A 8 2 3600 x 2 3 example. AwEAAag=",
	"a. RRSIG A 8 2 3600 1 2 3 @ AwEAAag=", "a. RRSIG A 8 2 3600 1 2 3 example.", "a. NSEC b. A NS SOA", "a. NSEC b. a ns type65534 TYPE1",
	"a. NSEC b. NS A", "a. NSEC b. A A A", "a. NSEC b.", "a. NSEC b. A ABCD99", "a. NSEC b. FOO", "a. NSEC b. \"A\"", "a. NSEC b. ( A\n NS )",
	"a. NSEC b. TYPE65536", "a. NSEC b. ſoa", "a. NSEC3 1 1 12 aabbccdd 2vptu5timamqttgl4luu9kg21e0aor3s A RRSIG", "a. NSEC3 1 1 12 - 2VPTU5TIMAMQTTGL4LUU9KG21E0AOR3S",
	"a. NSEC3 1 1 12 aabbcc 2VPTU5TI", "a. NSEC3 1 1 12 aabbcc 2VPTU5T", "a. NSEC3 1 1 12 aabbcc 2VPTU5", "a. NSEC3 1 1 12 aabbcc 2VPTU5TIW",
	"a. NSEC3 1 1 12 aabbcc 2VPTU=", "a. NSEC3 1 1 12 aab 2VPTU5TIMAMQTTGL4LUU9KG21E0AOR3S", "a. NSEC3 1 1 12 aab 2VPTU5TIMAMQTTGL4LUU9KG21E0AOR3W",
	"a. NSEC3 1 1 12 aabb 2VPTU5TIMAMQTTGL4LUU9KG21E0AOR3W", "a. NSEC3 1 1 12 aabb 2VPTU5TIMAMQTTGL4LUU9KG21E0AOR3S FOO", "a. NSEC3 1 1 12 aabb",
	"a. NSEC3 1 1 12", "a. NSEC3 1 1 12 ", "a. NSEC3 1 1 12 - ", "a. NSEC3 300 1 12 - X", "a. NSEC3 1 300 12 - X", "a. NSEC3 1 1 70000 - X",
	"a. NSEC3 1 1 1 - 2VPTU5TIMAMQTTGL4LUU9KG21E0AOR3S NS A", "a. NSEC3PARAM 1 0 12 aabbccdd", "a. NSEC3PARAM 1 0 12 -", "a. NSEC3PARAM 1 0 12",
	"a. NSEC3PARAM 1 0 12 ", "a. NSEC3PARAM 1 0 12 aab", "a. NSEC3PARAM 1 0 12 aab x", "a. NSEC3PARAM 1 0 12 aa x", "a. NSEC3PARAM 1 0 12 aa ",
	"a. NSEC3PARAM 300 0 12 aa", "a. CSYNC 66 3 A NS AAAA", "a. CSYNC 66 3", "a. CSYNC 66 3 FOO", "a. CSYNC x 3 A", "a. CSYNC 66 70000 A",
	"a. CSYNC 66", "a. ZONEMD 2018031500 1 1 FEBE3D4CE2EC2FFA4BA99D46CD69D6D29711E55217057BEE7EB1A7B641A47BA7FED2DD5B97AE499FAFA4F22C6BD647DE",
	"a. ZONEMD 2018031500 1 1 ( FEBE 3D4C )", "a. ZONEMD 2018031500 1 1 FEB", "a. ZONEMD x 1 1 FE", "a. ZONEMD 1 300 1 FE", "a. ZONEMD 1 1 300 FE",
	"a. ZONEMD 1 1 1", "a. RRSIG None 8 2 3600 1 2 3 a. AQ==", "a. NSEC b. None", "a. NSEC b. Reserved", "a. NSEC b. RESERVED",
	"a. NSEC3 1 1 1 abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab 2VPTU5TIMAMQTTGL4LUU9KG21E0AOR3S",
	"a. NSEC3 1 1 1 " + strings.Repeat("ab", 256) + " 2VPTU5TI", "a. NSEC3PARAM 1 1 1 " + strings.Repeat("ab", 256),
	"a. NSEC3 1 1 1 - " + strings.Repeat("2VPTU5TI", 52), "a. NSEC3 1 1 1 - " + strings.Repeat("2VPTU5TI", 51),
	"a. NSEC3PARAM 1 1 1 abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab",
	"a. RRSIG A 8 2 3600 1 2 3 a\\1x. AQ==", "a. NSEC a\\1x. A", "a. NSEC3 1 1 1 - 2VPTU5TI\r", "a. DS 1 5 1 ab\\", "a. DS 1 5 1 ab;c",
	"a. RRSIG A 8 2 3600 1 2 3 a. ( AQ==\n AQ== )", "a. NSEC3 1 1 1 \"\" X", "a. NSEC3 1 1 1 - \"\"", "a. CSYNC 1 1 \"A\"", "a. RRSIG A 8 2 3600 20230101000000 2023010100000a 1 a. AQ==",
	"a. RRSIG A ed25519 2 3600 1 2 3 a. AQ==", "a. RRSIG \"A\" 8 2 3600 1 2 3 a. AQ==",
	"a. SVCB x .", "a. SVCB 1 . alpn=h2,", "a. SVCB 1 . alpn= x", "a. HTTPS 1 . alpn=\"h2\"x",
	"a. SVCB 1", "a. SVCB 1 . key65535", "a. SVCB 1 . port=1 port=2", "a. SVCB 1 . mandatory=foo,,",
	"a. SVCB 1 . dohpath=\\065", "a. SVCB 1 . ipv6hint=1.2.3.4", "a. HTTPS 1 . alpn=\"h2,h3\\\\,x\" no-default-alpn port=443 ipv4hint=1.2.3.4,5.6.7.8 ech=AQID ipv6hint=2001:db8::1 dohpath=/q{?dns} key9=\"a b\\\"c\"", "a. SVCB 0 svc.example.",
	"a. SVCB 1 . alpn=", "a. SVCB 1 . alpn=\"", "a. SVCB 1 . alpn=\"x", "a. SVCB 1 . \"alpn\"",
	"a. SVCB 1 . =x", "a. SVCB 1 . key0=x", "a. SVCB 1 . key7=x", "a. SVCB 1 . key08=x",
	"a. SVCB 1 . key8=\\256", "a. SVCB 1 . key8=\\", "a. SVCB 1 . ech=@@", "a. SVCB 1 . no-default-alpn=x",
	"a. SVCB 1 . port=x", "a. SVCB 1 . ipv4hint=", "a. SVCB 1 . ipv4hint=::1", "a. SVCB 1 . ipv4hint=1.2.3",
	"a. SVCB 1 . ipv6hint=::ffff:1.2.3.4", "a. SVCB 1 . ipv6hint=::1,", "a. SVCB 1 . ipv6hint=,::1", "a. SVCB 1 . alpn=a\\\\b",
	"a. SVCB 1 . alpn=a\\\\\\\\b", "a. SVCB 1 . alpn=a\\\\", "a. SVCB 1 . alpn=,a", "a. SVCB 1 . alpn=a,,b",
	"a. SVCB 1 . alpn=a\\", "a. SVCB 1 . alpn=\\044", "a. SVCB 1 . alpn=\"a\"port=1", "a. SVCB 1 . ( alpn=h2\n port=1 )",
	"a. SVCB 1 . alpn=h2 ; c", "a. SVCB 1 . alpn= ; c", "a. SVCB 1 . mandatory=alpn,port alpn=h2 port=1", "a. SVCB 1 . key65534=\"\"",
	"a. SVCB 1 x", "a. SVCB 1 . port=\"\"", "a. SVCB 1 . alpn=a\"b\"", "a. HTTPS 1 . alpn=h3 alpn=h2",
	"a. SVCB 1 . mandatory=key65535,key8,port", "a. SVCB 1 . key8", "a. SVCB 1 . key8= key9=\"\"", "a. SVCB 1 . ech=\"AQ\\nID\"",
	"a. SVCB 1 . ech=AQ==", "a. SVCB 1 . ipv6hint=::1%eth0", "a. SVCB 1 . ipv4hint=01.2.3.4", "a. SVCB 1 . port=+1",
	"a. SVCB 1 . port=65536", "a. SVCB 1 . alpn=\\\\\\044", "a. SVCB 1 . dohpath=\"a\\\"b\"", "a. SVCB 1 . key8=\\06",
	"a. SVCB 1 . key8=\\0650", "a. SVCB 1 . alpn=\"a\" \"b\"", "a. SVCB 1 . alpn=\"a\"\tport=1", "a. SVCB 1 . alpn=\nb. A 1.2.3.4",
	"a. HTTPS 0 . alpn=h2", "a. SVCB 65536 .", "a. SVCB 1 . ALPN=h2", "a. SVCB 1 . key=x",
	"a. SVCB 1 . key1x=y", "a. HTTPS 1 . no-default-alpn=\"\"",
	"", " ", "\n", "; only a comment", "a.example. 300 IN A 1.2.3.4", "a 1.2.3.4", "a. A 1.2.3.4", "a. IN 300 A 1.2.3.4",
	"a. 300 A 1.2.3.4", "a. IN A 1.2.3.4 ; c", "a. IN A 1.2.3.4 garbage", "a. IN A 1.2.3.4 ", "a. IN A 1.2.3", "a. IN A 1.2.3.4.5",
	"a. IN A ::1", "a. IN A 01.2.3.4", "a. IN A 256.1.1.1", "a. IN AAAA ::1", "a. IN AAAA 1.2.3.4", "a. IN AAAA ::ffff:1.2.3.4",
	"a. IN AAAA 2001:db8::1%eth0", "a. IN AAAA 1:2:3:4:5:6:7:8:9", "a. A", "a. IN A", "a. NS", "a. TYPE65400",
	"a. TXT", "a. SOA", "a. CAA", "a. IN A ", "a. IN A\t;c", "a. 1W2d3H4m5s A 1.1.1.1", "a. 1w A 1.1.1.1", "a. 4294967296 A 1.1.1.1",
	"a. 4294967295 A 1.1.1.1", "a. 99999999999 A 1.1.1.1", "a. 1x A 1.1.1.1", "a. CLASS1 A 1.1.1.1", "a. CLASS65535 A 1.1.1.1",
	"a. CLASS65536 A 1.1.1.1", "a. CLASS0 A 1.1.1.1", "a. TYPE1 1.1.1.1", "a. TYPE0 \\# 0", "a. TYPE65536 \\# 0", "a. type1 1.1.1.1",
	"a. in a 1.1.1.1", "a. ſoa a. b. 1 2 3 4 5", "a. ın A 1.1.1.1", "a. CH TXT foo", "a. HS NS x.", "a. NONE A", "a. ANY A",
	"a. IN MX 10 mail", "a. IN MX 65536 mail", "a. IN MX x mail", "a. IN MX 10", "a. IN MX 10 mail.example. extra",
	"a. IN SOA ns mbox 1 2 3 4 5", "a. IN SOA ns mbox 1 2h 3m 4d 5w", "a. IN SOA ns mbox 1h 2 3 4 5", "a. IN SOA ns mbox",
	"a. IN SOA ns mbox 1", "a. IN SOA ns mbox 1 2", "a. IN SOA ns mbox 4294967296 2 3 4 5", "a. IN SOA ns mbox 1 4294967296 3 4 5",
	"a. IN SOA ns", "a. IN SOA ( ns mbox\n 1 ; serial\n 2 3 4 5 )", "a. IN SOA ns mbox 1 2 3 4 x", "a. IN SRV 1 2 3 t",
	"a. IN SRV 1 2 3", "a. IN SRV 1 2 65536 t", "a. IN SRV x 2 3 t", "a. IN SRV 1 x 3 t", "a. IN TXT foo bar", "a. IN TXT \"foo bar\"",
	"a. IN TXT \"\"", "a. IN TXT \"\" \"\"", "a. IN TXT \"a\"\"b\"", "a. IN TXT \"unterminated", "a. IN TXT \\065\\066 \\\" x\\",
	"a. IN TXT ( a\n b )", "a. IN TXT \"a\nb\"", "a. IN TXT " + strings.Repeat("x", 300), "a. IN TXT \"" + strings.Repeat("y", 256) + "\"",
	"a. IN TXT \\999", "a. IN TXT a;b", "a. IN TXT \"a;b\"", "a. IN TXT (a", "a. IN TXT a)", "a. IN TXT ((a))",
	"a. IN CAA 0 issue \"ca.example\"", "a. IN CAA 128 iodef \"mailto:x@y\"", "a. IN CAA 256 issue \"x\"", "a. IN CAA 0 issue x",
	"a. IN CAA 0 issue", "a. IN CAA 0 issue \"a\" \"b\"", "a. IN CAA 0 \"issue\" \"x\"", "a. IN CAA 0 is\\255sue \"x\"", "a. IN CAA 0",
	"a. IN CAA 0 issue \"\"", "a. IN NS ns", "a. IN NS ns.example.", "a. IN NS @", "a. IN NS ..", "a. IN NS a..b",
	"a. IN CNAME a b", "a. IN PTR " + strings.Repeat("a", 64), "a. IN DNAME x", "a. IN PTR \\000.", "@ IN A 1.1.1.1",
	"a.. IN A 1.1.1.1", "a IN A 1.1.1.1", "\"a\" IN A 1.1.1.1", "a. IN A \"1.1.1.1\"", "a. IN TYPE65400 \\# 3 abcdef",
	"a. IN TYPE65400 \\# 3 ab cd ef", "a. IN TYPE65400 \\# 3 abcd", "a. IN TYPE65400 \\# 0", "a. IN TYPE65400 \\# 2 zz00",
	"a. IN TYPE65400 \\# 1 0G", "a. IN TYPE65400 \\# x 00", "a. IN TYPE65400 \\# 65536 00", "a. IN TYPE65400 abcd",
	"a. IN TYPE65400 \\#", "a. IN A \\# 4 01020304", "a. IN A \\# 5 0102030405", "a. IN A \\# 3 010203", "a. IN A \\# 0",
	"a. IN TXT \\# 0", "a. IN TXT \\# 4 03616263", "a. IN MX \\# 3 000a00", "a. IN SOA \\# 1 00", "a. IN NS \\# 2 c000",
	"a. IN CAA \\# 4 00016100", "a. IN CAA \\# 3 0001ff", "a. IN HINFO \\# 4 01610162", "a. IN NULL \\# 2 abcd", "a. IN OPT \\# 0",
	"a. IN ANY \\# 2 abcd", "a. IN ANY", "a. IN OPT", "a. IN NULL", "a. IN TSIG", "a. OPT x", "a. ANY x", "a. NULL x", "a. TSIG x",
	"a. IN A 1.1.1.1\nb. IN A 2.2.2.2", "\n\na. IN A 1.1.1.1", "a. IN A 1.1.1.1\r", "a.\r\nIN A 1.1.1.1", "  IN A 1.1.1.1",
	"a. ( IN A 1.1.1.1 )", "a. IN ( A 1.1.1.1", "a. IN A 1.1.1.1 )", "a. IN A ( 1.1.1.1 ) x", "a. IN\\ A 1.1.1.1", "a\\. IN A 1.1.1.1",
	"a. IN A 1.1.1.1 \\", "a.\tIN\tA\t1.1.1.1", "a. 300 300 A 1.1.1.1", "a. IN IN A 1.1.1.1", "a. IN CH A 1.1.1.1", "a. 300 IN 300 A 1.1.1.1",
	"a. FOO 1.1.1.1", "a. IN \\# 1 00", "a. \\# 1 00", "a. IN TYPE65400 \\# 1 00 ; c", "a. IN TYPE65400 \\# 1 0 0",
	strings.Repeat("a", 600) + ". IN A 1.1.1.1", "a. IN TXT " + strings.Repeat("\"x\" ", 200), "a. IN A 1.1.1.1;c", "a.;c IN A 1.1.1.1",
	"a. IN TYPE65400 ( \\# 2\n abcd )", "a. IN A 1.1.1.1 \"x\"", "a. IN TXT \"x\" ; \"y\"", "a. IN MX 10 \"mail\"", "a. IN NS \"ns\"",
	"a. IN SRV 1 2 3 \"t\"", "a. IN CAA \"0\" issue \"x\"", "a. IN TXT \"\\\"\"", "a. IN TXT \"\\\\\"", "a. IN TXT \\\\",
	"a. SPF \"v=spf1 -all\"", "a. SPF", "a. SPF (x", "a. AVC a \"b c\"", "a. AVC \"x", "a. NINFO a b", "a. NINFO a)",
	"a. SPF \\# 3 026869", "a. NINFO \\# 0", "a. AVC \\# 2 0500",
	"a. IN A 0.0.0.0", "a. IN AAAA ::", "a. IN AAAA 1::2::3", "a. IN AAAA :::", "a. IN AAAA ::1x",
	"a. HINFO", "a. HINFO \"x86\" \"Linux\"", "a. HINFO x86 Linux", "a. HINFO \"x86 Linux\"", "a. HINFO \"one\"", "a. HINFO a b c d",
	"a. HINFO \"a\\ b\"", "a. HINFO \"a\u00a0b\"", "a. HINFO \"a\u2003b\"", "a. HINFO \"a\\tb\"", "a. HINFO \"\" \"\"", "a. HINFO \"\"",
	"a. HINFO \"x", "a. HINFO \"" + strings.Repeat("c", 300) + "\"", "a. HINFO \"" + strings.Repeat("c", 510) + "\"", "a. TXT " + strings.Repeat("c", 510), "a. HINFO c " + strings.Repeat("o", 300), "a. HINFO a\\",
	"a. HINFO \\# 2 0000", "a. HINFO \\# 1 00", "a. HINFO \\# 3 016100",
	"a. RP mbox.a. txt.a.", "a. RP mbox txt", "a. RP @ @", "a. RP mbox", "a. RP mbox. txt. x", "a. RP a..b c.", "a. RP a. \\1x",
	"a. AFSDB 1 h.a.", "a. AFSDB 65536 h.", "a. AFSDB x h.", "a. AFSDB 1", "a. AFSDB 1 \"h\"", "a. AFSDB 1 h. j",
	"a. SSHFP 1 1 dd465c09cfa51fb45020cc83316fff21b9ec74ac", "a. SSHFP 1 1 DD46 5C09", "a. SSHFP 1 1 abc", "a. SSHFP 1 1 zz",
	"a. SSHFP 1 1 ab\\", "a. SSHFP 256 1 ab", "a. SSHFP 1 x ab", "a. SSHFP 1 1", "a. SSHFP 1 1 \"ab\"", "a. SSHFP 1 1 a;b", "a. SSHFP 1",
	"a. TLSA 3 1 1 abcdef", "a. TLSA 3 1 1 ab cd ef", "a. TLSA 3 1 1", "a. TLSA 3 1", "a. TLSA 3 1 256 ab", "a. TLSA 3 x 1 ab", "a. TLSA 3 1 1 a",
	"a. TLSA 3 1 1 ag", "a. TLSA 3 1 1 (ab\n cd)", "a. TLSA 3 1 1 \"ab\"", "a. SMIMEA 3 1 1 abcdef", "a. SMIMEA 3 1 1 a", "a. SMIMEA x 1 1 ab",
	"a. SMIMEA 3 1 1 " + strings.Repeat("ab", 80), "a. TLSA \\# 3 030101", "a. TLSA \\# 2 0301",
	"a. OPENPGPKEY AQID", "a. OPENPGPKEY AQ==", "a. OPENPGPKEY AQI=", "a. OPENPGPKEY AQ", "a. OPENPGPKEY A", "a. OPENPGPKEY AQ=",
	"a. OPENPGPKEY AQ==AQ==", "a. OPENPGPKEY AQ== x", "a. OPENPGPKEY A Q I D", "a. OPENPGPKEY !!!!", "a. OPENPGPKEY AQ=x", "a. OPENPGPKEY =",
	"a. OPENPGPKEY AB==", "a. OPENPGPKEY AQ\r==", "a. OPENPGPKEY \"AQID\"", "a. OPENPGPKEY AQID;c", "a. OPENPGPKEY ( AQ\n ID )",
	"a. URI 10 1 \"https://example.com/\"", "a. URI 10 1 https://x/", "a. URI 10 1", "a. URI 10 1 \"a\" \"b\"", "a. URI 10 1 \"\"",
	"a. URI 10 x \"a\"", "a. URI 65536 1 \"a\"", "a. URI 10 1 \"a\\\"b\"", "a. URI 10 1 \"\\065\"", "a. URI 10 1 \"" + strings.Repeat("u", 300) + "\"",
	"a. URI 10 1 \"x", "a. URI \\# 4 000a0001",
	"a. NAPTR 100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:x@y!\" .", "a. NAPTR 100 10 \"\" \"\" \"\" r", "a. NAPTR 100 10 u \"s\" \"r\" .",
	"a. NAPTR 100 10 \"u\" s \"r\" .", "a. NAPTR 100 10 \"u\" \"s\" r .", "a. NAPTR 100 10 \"u\" \"s\" \"r\"", "a. NAPTR 100 10 \"u\" \"s\" \"r\" . x",
	"a. NAPTR 100", "a. NAPTR x 10 \"\" \"\" \"\" .", "a. NAPTR 100 x \"\" \"\" \"\" .", "a. NAPTR 100 10 \"a b\" \"\" \"\" .",
	"a. NAPTR 100 10 \"u\"\"s\" \"r\" .", "a. NAPTR 100 10 \"u\" \"s\" \"r\" a..b", "a. NAPTR 100 10 \"\\\\\" \"\\065\" \"\\\"\" .",
	"a. NAPTR 100 10 \"" + strings.Repeat("f", 256) + "\" \"\" \"\" .",
	"a. CERT PKIX 1 RSASHA256 AQID", "a. CERT 1 1 8 AQID", "a. CERT pkix 1 8 AQID", "a. CERT PKIX 1 rsasha256 AQID", "a. CERT URI 0 PRIVATEOID AQ==",
	"a. CERT 65536 1 8 AQID", "a. CERT X 1 8 AQID", "a. CERT 1 x 8 AQID", "a. CERT 1 1 256 AQID", "a. CERT 1 1 8", "a. CERT 1 1 8 A",
	"a. CERT 1 1 8 AQ ID", "a. CERT 1 1 8 \"AQID\"", "a. CERT IACPKIX 65535 INDIRECT AQID", "a. CERT IPIX 1 ECC-GOST AQID", "a. CERT 1",
	"a. LOC 52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m", "a. LOC 52 N 4 E 0", "a. LOC 52 22 N 4 53 E 0m", "a. LOC 90 N 180 W 0",
	"a. LOC 91 N 4 E 0", "a. LOC 90 1 N 4 E 0", "a. LOC 90 0 0.001 N 4 E 0", "a. LOC 52 60 N 4 E 0", "a. LOC 52 22 60 N 4 E 0",
	"a. LOC 52 22 59.9999 N 4 E 0", "a. LOC 52 22 -1 N 4 E 0", "a. LOC 52 22 NaN N 4 E 0", "a. LOC 52 22 1e1 N 4 E 0", "a. LOC 52 22 0x1p3 N 4 E 0",
	"a. LOC 52 22 1_0 N 4 E 0", "a. LOC 52 22 1__0 N 4 E 0", "a. LOC 52 22 _1 N 4 E 0", "a. LOC 52 22 .5 N 4 E 0", "a. LOC 52 22 5. N 4 E 0",
	"a. LOC 52 22 + N 4 E 0", "a. LOC 52 22 inf N 4 E 0", "a. LOC 52 22 0.29 N 4 E 0.29", "a. LOC 52 n 4 e 0", "a. LOC 52 s 4 w 0",
	"a. LOC 52 X 4 E 0", "a. LOC 52 22 23 X 4 E 0", "a. LOC 52 N 181 E 0", "a. LOC 52 N 180 1 E 0", "a. LOC 52 N 4 60 E 0",
	"a. LOC 52 N 4 0 60 E 0", "a. LOC 52 N 4 0 1 X 0", "a. LOC 52 N 4 X 0", "a. LOC 52 N 4 E", "a. LOC 52 N 4 E m", "a. LOC 52 N 4 E xm",
	"a. LOC 52 N 4 E 1M", "a. LOC 52 N 4 E -100001m", "a. LOC 52 N 4 E 50000000", "a. LOC 52 N 4 E 1e300", "a. LOC 52 N 4 E -1e300",
	"a. LOC 52 N 4 E inf", "a. LOC 52 N 4 E 1e19", "a. LOC 52 N 4 E 127942.63499999998",
	"a. LOC 52 N 4 E -1.413096785e+06", "a. LOC 52 N 4 E -5.441152515e+06", "a. LOC 52 N 4 E -Inf", "a. LOC 52 N 4 E nan", "a. LOC 52 N 4 E 1e309", "a. LOC 52 N 4 E 0x1.8p1",
	"a. LOC 52 N 4 E 0x1p-1080", "a. LOC 52 N 4 E 0x1p1024", "a. LOC 52 N 4 E 0x_1p3", "a. LOC 52 N 4 E 0x1p", "a. LOC 52 N 4 E 0x",
	"a. LOC 52 N 4 E 1.005", "a. LOC 52 N 4 E 42849672.95", "a. LOC 52 N 4 E 0 1m", "a. LOC 52 N 4 E 0 1.5m 2.25m 3.1m",
	"a. LOC 52 N 4 E 0 .01 0.1 9.99", "a. LOC 52 N 4 E 0 90000000 90000000.00 90000000.01", "a. LOC 52 N 4 E 0 90000001",
	"a. LOC 52 N 4 E 0 1.234", "a. LOC 52 N 4 E 0 +1", "a. LOC 52 N 4 E 0 1.+1", "a. LOC 52 N 4 E 0 1. 2", "a. LOC 52 N 4 E 0 . 2",
	"a. LOC 52 N 4 E 0 m", "a. LOC 52 N 4 E 0 1 2 3 4 5", "a. LOC 52 N 4 E 0 1 2 x 4", "a. LOC 52 N 4 E 0 1 \"2\"",
	"a. LOC 52 N 4 E 0 0000000000000000000001", "a. LOC 52 N 4 E 0 123456789012345678901", "a. LOC 52 N 4 E 0 0.0 0 00.00",
	"a. LOC 52 N 4 E 0 (1\n 2)", "a. LOC 52 N 4 E 0 1;c", "a. LOC x N 4 E 0", "a. LOC", "a. LOC 52", "a. LOC 52 N",
	"a. LOC \\# 16 0012161300000000000000000000000000", "a. LOC \\# 16 00121613800000008000000000989680",
	"a. MB mb.example.",
	"a. MD md",
	"a. MF a..b",
	"a. MG @",
	"a. MR mr. x",
	"a. NSAP-PTR ptr.example.",
	"a. NSAP-PTR",
	"a. MINFO r.example. e.example.",
	"a. MINFO r.example.",
	"a. TALINK p. n.",
	"a. TALINK p.",
	"a. KX 10 kx.example.",
	"a. KX x kx.example.",
	"a. KX 70000 kx.",
	"a. RT 0 host.",
	"a. RT 1",
	"a. LP 10 l64.example.",
	"a. PX 10 map822. mapx400.",
	"a. PX 10 map822.",
	"a. L32 10 10.1.2.3",
	"a. L32 10 ::ffff:10.1.2.3",
	"a. L32 10 2001:db8::1",
	"a. L32 10 10.1.2",
	"a. L64 10 2001:0DB8:1140:1000",
	"a. L64 10 2001:0DB8:1140",
	"a. L64 10 2001-0DB8:1140:1000",
	"a. L64 10 2001:0DB8:1140:10000",
	"a. NID 10 0014:4fff:ff20:ee64",
	"a. NID 10 zz14:4fff:ff20:ee64",
	"a. EUI48 00-00-5e-00-53-2a",
	"a. EUI48 00-00-5e-00-53",
	"a. EUI48 00-00-5e-00-53-zz",
	"a. EUI48 00:00:5e:00:53:2a",
	"a. EUI64 00-00-5e-ef-10-00-00-2a",
	"a. EUI64 00-00-5e-ef-10-00-00-zz",
	"a. EUI64 00-00-5e-ef-10-00-00",
	"a. UID 10",
	"a. UID 4294967296",
	"a. GID x",
	"a. X25 311061700956",
	"a. X25 \"311 061\"",
	"a. X25 31106\\0657",
	"a. UINFO \"hello world\"",
	"a. UINFO \"a\" \"b\"",
	"a. GPOS -32.6882 116.8652 10.0",
	"a. GPOS -32.6882 116.8652",
	"a. GPOS x 116.8652 10.0",
	"a. GPOS 1e5 0x10 inf",
	"a. EID 3600AAFF",
	"a. EID 3600 AAFF",
	"a. EID 36z0",
	"a. NIMLOC 3600AAFF",
	"a. DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=",
	"a. DHCID AAIB Y2/A",
	"a. DHCID AAI",
	"a. APL 1:192.168.32.0/21 !1:192.168.38.0/28",
	"a. APL 1:224.0.0.0/4 2:FF00:0:0:0:0:0:0:0/8",
	"a. APL 2:::ffff:1.2.3.0/120",
	"a. APL 1:::ffff:1.2.3.0/120",
	"a. APL 2:1.2.3.0/24",
	"a. APL 1:1.2.3.4/24",
	"a. APL 3:1.2.3.0/24",
	"a. APL x:1.2.3.0/24",
	"a. APL :1.2.3.0/24",
	"a. APL !:1.2.3.0/24",
	"a. APL 70000x:1.2.3.0/24",
	"a. APL 6553x:1.2.3.0/24",
	"a. APL 1.2.3.0/24",
	"a. APL 1:1.2.3.0",
	"a. APL 1:1.2.3.0/33",
	"a. APL 1:1.2.3.0/024",
	"a. APL 1:1.2.3.0/+24",
	"a. APL 2:fe80::%eth0/64",
	"a. APL 1:01.2.3.0/24",
	"a. APL \"1:1.2.3.0/24\"",
	"a. APL 1:0.0.0.0/0",
	"a. APL 1:1.2.3.0/99999999",
	"a. APL é:1.2.3.0/24",
	"a. HIP 2 200100107B1A74DF365639CC39F1D578 AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p9+LrV4e19WzK00+CI6zBCQTdtWsuxKbWIy87UOoJTwkUs7lBu+Upr1gsNrut79ryra+bSRGQb1slImA8YVJyuIDsj7kwzG7jnERNqnWxZ48AWkskmdHaVDP4BcelrTI3rMXdXF5D rvs.example.com.",
	"a. HIP 2 200100107b1a74df365639cc39f1d578 AwEAAQ== a. b",
	"a. HIP 2 2001 AwEAAQ==",
	"a. HIP 2 200 AwEAAQ==",
	"a. HIP 2 20zz AwEAAQ==",
	"a. HIP 2 2001 AwEAAQ=",
	"a. HIP 2 2001",
	"a. HIP 2 2001 AwEAAQ== \"x\"",
	"a. HIP 300 2001 AwEAAQ==",
	"a. IPSECKEY 10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
	"a. IPSECKEY 10 0 2 . AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
	"a. IPSECKEY 10 0 2 x AQ==",
	"a. IPSECKEY 10 1 2 ::ffff:1.2.3.4 AQ==",
	"a. IPSECKEY 10 2 2 ::ffff:1.2.3.4 AQ==",
	"a. IPSECKEY 10 2 2 2001:db8::1 AQ==",
	"a. IPSECKEY 10 1 2 2001:db8::1 AQ==",
	"a. IPSECKEY 10 2 2 x AQ==",
	"a. IPSECKEY 10 3 2 gw.example. AQ==",
	"a. IPSECKEY 10 3 2 gw AQ==",
	"a. IPSECKEY 10 3 2 a..b AQ==",
	"a. IPSECKEY 10 7 2 whatever AQ==",
	"a. IPSECKEY 10 1 2 1.2.3.4",
	"a. IPSECKEY 10 1 2 1.2.3.4 AQ=",
	"a. IPSECKEY 10 1 2 1.2.3.4 AQ== AQ==",
	"a. AMTRELAY 10 0 1 203.0.113.15",
	"a. AMTRELAY 10 1 0 .",
	"a. AMTRELAY 10 1 1 203.0.113.15",
	"a. AMTRELAY 10 0 2 2001:db8::15",
	"a. AMTRELAY 128 1 3 amtrelays.example.com.",
	"a. AMTRELAY 10 2 1 1.2.3.4",
	"a. AMTRELAY 10 0 129 1.2.3.4",
	"a. AMTRELAY 10 0 128 .",
	"a. AMTRELAY 10 0 5 junk",
	"a. AMTRELAY 10 0 1 1.2.3.4 x",
	"a. TKEY hmac-md5.sig-alg.reg.int. 2 abcd 0 \"\"",
	"a. TKEY hmac-md5.sig-alg.reg.int. 2 abcd 1 ef trailing junk",
	"a. TKEY hmac. 1 abcd 0 ef",
	"a. TKEY hmac 2 abcd 1 ef",
	"a. TKEY hmac. 300 abcd 1 ef",
	"a. TKEY hmac. 2 abcg 1 ef",
	"a. TKEY \"x\" 2 abcd 1 ef",
	"a. TKEY hmac. 2 abcd 1",
	"a. TKEY hm\\#ac. 2 aBcd 1 Ef", "a. IN SOA \\\r# 1 00", "$INCLUDE /",
	"$INCLUDE E /\\", "a(. HINFO \\# )1 00",
	"a. NULL 00",
	"a. TSIG x",
}

// mutate applies a few random edits to s.
func mutate(r *rand.Rand, s string) string {
	b := []byte(s)
	alphabet := " \t\n;()\"\\#$@.:0123456789abcAIN\r\x00\xc5\xbfNSEWmx_=+/-,k"
	for n := 1 + r.Intn(3); n > 0; n-- {
		switch r.Intn(4) {
		case 0:
			if len(b) > 0 {
				i := r.Intn(len(b))
				b = append(b[:i], b[i+1:]...)
			}
		case 1:
			i := r.Intn(len(b) + 1)
			b = append(b[:i], append([]byte{alphabet[r.Intn(len(alphabet))]}, b[i:]...)...)
		case 2:
			if len(b) > 0 {
				b[r.Intn(len(b))] = alphabet[r.Intn(len(alphabet))]
			}
		default:
			if len(b) > 1 {
				i, j := r.Intn(len(b)), r.Intn(len(b))
				if i > j {
					i, j = j, i
				}
				b = append(append([]byte{}, b[:j]...), b[i:]...)
			}
		}
	}
	return string(b)
}

func packAnswer(rr dns.RR) (string, error) {
	m := new(dns.Msg)
	m.Extra = []dns.RR{rr}
	wire, err := m.Pack()
	return hex.EncodeToString(wire), err
}

// goRoundTrip says whether miekg parses its own text for rr back to the
// same record, taking an NSEC3 record's lengths as decoded (nsec3Lengths).
func goRoundTrip(rr dns.RR) bool {
	back, err := dns.NewRR(rr.String())
	if err != nil || back == nil {
		return false
	}
	if fixed := nsec3Lengths(back); fixed != nil {
		back = fixed
	}
	a, errA := packAnswer(rr)
	b, errB := packAnswer(back)
	if errA != nil || errB != nil {
		return errA != nil && errB != nil && rr.String() == back.String()
	}
	return a == b
}

// badNameEscape says whether a name has an escape Blood's packer refuses:
// a backslash and one or two digits, \DDD above 255, or a final lone
// backslash (miekg then appends the origin and the name stays relative).
func badNameEscape(name string) bool {
	for i := 0; i < len(name); i++ {
		if name[i] != '\\' {
			continue
		}
		if i+1 == len(name) {
			return true
		}
		n := 0
		for n < 3 && i+1+n < len(name) && name[i+1+n] >= '0' && name[i+1+n] <= '9' {
			n++
		}
		if n == 1 || n == 2 || (n == 3 && name[i+1:i+4] > "255") {
			return true
		}
		i++
	}
	return false
}

// splitError splits a ParseError's text, `dns: message: "token" at line:
// L:C`, into the message, the token and the position. A token's own quotes
// are escaped, so the first `: "` ends the message.
func splitError(text string) (msg, tok string, line, col int, ok bool) {
	end := strings.LastIndex(text, " at line: ")
	if !strings.HasPrefix(text, "dns: ") || end < 0 {
		return "", "", 0, 0, false
	}
	i := strings.Index(text, ": \"")
	for i >= 0 && i < end {
		if t, err := strconv.Unquote(text[i+2 : end]); err == nil {
			if _, err := fmt.Sscanf(text[end+len(" at line: "):], "%d:%d", &line, &col); err != nil {
				return "", "", 0, 0, false
			}
			return text[len("dns: "):i], t, line, col, true
		}
		if j := strings.Index(text[i+1:], ": \""); j >= 0 {
			i += 1 + j
		} else {
			break
		}
	}
	return "", "", 0, 0, false
}

// unsupported says whether Blood's error is one of its "not supported yet"
// refusals: a type with no text parser yet.
func unsupported(msg string) bool {
	return strings.HasSuffix(msg, " presentation format not supported yet")
}

// decodeError says whether msg is a Go hex, base64 or base32 decoding
// error, which Blood reports at parse time.
func decodeError(msg string) bool {
	return strings.HasPrefix(msg, "encoding/hex: invalid byte: ") || msg == "encoding/hex: odd length hex string" ||
		strings.HasPrefix(msg, "illegal base64 data at input byte ") || strings.HasPrefix(msg, "illegal base32 data at input byte ")
}

// nsec3Lengths is rr with the salt and hash lengths miekg's parse should
// have set, when rr is an NSEC3 record whose salt and next hashed owner
// decode but whose lengths are not theirs: miekg always sets the hash
// length to 20 and the salt length to uint8(len(salt text))/2. Else nil.
func nsec3Lengths(rr dns.RR) dns.RR {
	n, ok := rr.(*dns.NSEC3)
	if !ok {
		return nil
	}
	var salt []byte
	if n.Salt != "-" {
		var err error
		if salt, err = hex.DecodeString(n.Salt); err != nil {
			return nil
		}
	}
	hashed, err := base32.HexEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(n.NextDomain))
	if err != nil || len(salt) > 255 || len(hashed) > 255 || (int(n.SaltLength) == len(salt) && int(n.HashLength) == len(hashed)) {
		return nil
	}
	fixed := *n
	fixed.SaltLength, fixed.HashLength = uint8(len(salt)), uint8(len(hashed))
	return &fixed
}

// oversized says whether rr is an NSEC3 or NSEC3PARAM whose salt, or an
// NSEC3 whose next hashed owner, decodes to more than 255 octets. miekg
// packs such a field with its length wrapped (the hash length is always
// 20); Blood refuses to pack it.
func oversized(rr dns.RR) bool {
	var salt string
	switch r := rr.(type) {
	case *dns.NSEC3:
		salt = r.Salt
		hashed, err := base32.HexEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(r.NextDomain))
		if err == nil && len(hashed) > 255 {
			return true
		}
	case *dns.NSEC3PARAM:
		salt = r.Salt
	default:
		return false
	}
	b, err := hex.DecodeString(salt)
	return err == nil && len(b) > 255
}

// canonicalText is rr as Blood prints it when there is no wire to unpack:
// the owner and AMTRELAY and IPSECKEY gateway hosts with canonical escapes,
// TKEY hex in lower case, and an NSEC3 or NSEC3PARAM salt and next hashed
// owner decoded and encoded again in upper case, which drops a final
// base32 group too short for an octet.
func canonicalText(rr dns.RR) dns.RR {
	m := dns.Copy(rr)
	m.Header().Name = canonicalName(m.Header().Name)
	upper := func(salt *string) {
		if b, err := hex.DecodeString(*salt); err == nil && len(b) > 0 {
			*salt = strings.ToUpper(hex.EncodeToString(b))
		}
	}
	switch r := m.(type) {
	case *dns.NSEC3:
		upper(&r.Salt)
		enc := base32.HexEncoding.WithPadding(base32.NoPadding)
		if b, err := enc.DecodeString(strings.ToUpper(r.NextDomain)); err == nil {
			r.NextDomain = enc.EncodeToString(b)
		}
	case *dns.NSEC3PARAM:
		upper(&r.Salt)
	case *dns.AMTRELAY:
		r.GatewayHost = canonicalName(r.GatewayHost)
	case *dns.IPSECKEY:
		r.GatewayHost = canonicalName(r.GatewayHost)
	case *dns.TKEY:
		r.Key, r.OtherData = strings.ToLower(r.Key), strings.ToLower(r.OtherData)
	}
	return m
}

// canonicalName is name with canonical escapes, as packing and unpacking
// it gives, or name itself when it does not pack.
func canonicalName(name string) string {
	buf := make([]byte, 512)
	off, err := dns.PackDomainName(name, buf, 0, nil, false)
	if err != nil {
		return name
	}
	out, _, err := dns.UnpackDomainName(buf[:off], 0)
	if err != nil {
		return name
	}
	return out
}

// tkeyLengths is rr with the key and other-data lengths of its decoded
// hex, when rr is a TKEY record whose hex decodes but whose lengths, as
// written in its text, are not those. Else nil.
func tkeyLengths(rr dns.RR) dns.RR {
	k, ok := rr.(*dns.TKEY)
	if !ok {
		return nil
	}
	key, err := hex.DecodeString(k.Key)
	other, err2 := hex.DecodeString(k.OtherData)
	if err != nil || err2 != nil || (int(k.KeySize) == len(key) && int(k.OtherLen) == len(other)) {
		return nil
	}
	fixed := *k
	fixed.KeySize, fixed.OtherLen = uint16(len(key)), uint16(len(other))
	return &fixed
}

// isTKEY says whether rr is a TKEY record.
func isTKEY(rr dns.RR) bool {
	_, ok := rr.(*dns.TKEY)
	return ok
}

// tkeyAlgorithmEscape says whether rr is a TKEY record whose algorithm has
// a name escape Blood's packer refuses.
func tkeyAlgorithmEscape(rr dns.RR) bool {
	k, ok := rr.(*dns.TKEY)
	return ok && badNameEscape(k.Algorithm)
}

// isIPv6 says whether s is an IPv6 address that is not IPv4-mapped.
func isIPv6(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() == nil
}

// fqdnTKEYWire is the wire miekg packs for rr, a TKEY record, with its
// algorithm made absolute, or "" when that does not pack.
func fqdnTKEYWire(rr dns.RR) string {
	m := dns.Copy(rr).(*dns.TKEY)
	m.Algorithm = dns.Fqdn(m.Algorithm)
	w, err := packAnswer(m)
	if err != nil {
		return ""
	}
	return w
}

// tkeyRelative says whether rr is a TKEY record with a relative algorithm
// name, which miekg's parse keeps as written.
func tkeyRelative(rr dns.RR) bool {
	k, ok := rr.(*dns.TKEY)
	return ok && !dns.IsFqdn(k.Algorithm)
}

// tkeyDecodeError is the error decoding rr's TKEY key, or else its other
// data, as hex, or "" when both decode.
func tkeyDecodeError(rr dns.RR) string {
	k := rr.(*dns.TKEY)
	if _, err := hex.DecodeString(k.Key); err != nil {
		return err.Error()
	}
	if _, err := hex.DecodeString(k.OtherData); err != nil {
		return err.Error()
	}
	return ""
}

// aplFamilyASCII is miekg's error for an APL family that does not parse,
// with the family quoted by strconv.QuoteToASCII instead of Quote; else "".
func aplFamilyASCII(msg string) string {
	const prefix = "dns: failed to parse APL family: strconv.ParseUint: parsing "
	rest, ok := strings.CutPrefix(msg, prefix)
	if !ok {
		return ""
	}
	quoted, err := strconv.QuotedPrefix(rest)
	if err != nil {
		return ""
	}
	family, _ := strconv.Unquote(quoted)
	if ascii := strconv.QuoteToASCII(family); ascii != quoted {
		return prefix + ascii + rest[len(quoted):]
	}
	return ""
}

// l32IPv6 says whether rr is an L32 record with an IPv6 locator.
func l32IPv6(rr dns.RR) bool {
	l, ok := rr.(*dns.L32)
	return ok && l.Locator32 != nil && l.Locator32.To4() == nil
}

// amtrelayDiscovery says whether rr is an AMTRELAY record with the D bit
// and an address or host gateway, which miekg packs without the gateway.
func amtrelayDiscovery(rr dns.RR) bool {
	a, ok := rr.(*dns.AMTRELAY)
	return ok && a.GatewayType&0x80 != 0 && a.GatewayType&0x7f >= 1 && a.GatewayType&0x7f <= 3
}

// nameField is a domain name in a record and the error for a bad one.
type nameField struct{ name, message string }

// nameMessages are the errors for the domain names the parsers read.
var nameMessages = map[string]bool{"bad owner name": true, "bad origin name": true, "bad NS Ns": true, "bad CNAME Target": true, "bad PTR Ptr": true,
	"bad DNAME Target": true, "bad MX Mx": true, "bad SOA Ns": true, "bad SOA Mbox": true, "bad SRV Target": true,
	"bad RP Mbox": true, "bad RP Txt": true, "bad AFSDB Hostname": true, "bad NAPTR Replacement": true, "bad SVCB Target": true,
	"bad RRSIG SignerName": true, "bad NSEC NextDomain": true, "bad MB Mb": true, "bad MD Md": true, "bad MF Mf": true,
	"bad MG Mg": true, "bad MR Mr": true, "bad NSAP-PTR Ptr": true, "bad MINFO Rmail": true, "bad MINFO Email": true,
	"bad TALINK PreviousName": true, "bad TALINK NextName": true, "bad KX Exchanger": true, "bad RT Host": true, "bad LP Fqdn": true,
	"bad PX Map822": true, "bad PX Mapx400": true, "bad HIP RendezvousServers": true, "IPSECKEY invalid gateway host": true,
	"AMTRELAY invalid gateway host": true}

// rrNames is the owner and the domain names in the RDATA, as miekg holds
// them, each with the error Blood gives for it.
func rrNames(rr dns.RR) []nameField {
	names := []nameField{{rr.Header().Name, "bad owner name"}}
	switch x := rr.(type) {
	case *dns.NS:
		names = append(names, nameField{x.Ns, "bad NS Ns"})
	case *dns.CNAME:
		names = append(names, nameField{x.Target, "bad CNAME Target"})
	case *dns.PTR:
		names = append(names, nameField{x.Ptr, "bad PTR Ptr"})
	case *dns.DNAME:
		names = append(names, nameField{x.Target, "bad DNAME Target"})
	case *dns.MX:
		names = append(names, nameField{x.Mx, "bad MX Mx"})
	case *dns.SOA:
		names = append(names, nameField{x.Ns, "bad SOA Ns"}, nameField{x.Mbox, "bad SOA Mbox"})
	case *dns.SRV:
		names = append(names, nameField{x.Target, "bad SRV Target"})
	case *dns.RP:
		names = append(names, nameField{x.Mbox, "bad RP Mbox"}, nameField{x.Txt, "bad RP Txt"})
	case *dns.AFSDB:
		names = append(names, nameField{x.Hostname, "bad AFSDB Hostname"})
	case *dns.NAPTR:
		names = append(names, nameField{x.Replacement, "bad NAPTR Replacement"})
	case *dns.SVCB:
		names = append(names, nameField{x.Target, "bad SVCB Target"})
	case *dns.HTTPS:
		names = append(names, nameField{x.Target, "bad SVCB Target"})
	case *dns.RRSIG:
		names = append(names, nameField{x.SignerName, "bad RRSIG SignerName"})
	case *dns.SIG:
		names = append(names, nameField{x.SignerName, "bad RRSIG SignerName"})
	case *dns.NSEC:
		names = append(names, nameField{x.NextDomain, "bad NSEC NextDomain"})
	case *dns.MB:
		names = append(names, nameField{x.Mb, "bad MB Mb"})
	case *dns.MD:
		names = append(names, nameField{x.Md, "bad MD Md"})
	case *dns.MF:
		names = append(names, nameField{x.Mf, "bad MF Mf"})
	case *dns.MG:
		names = append(names, nameField{x.Mg, "bad MG Mg"})
	case *dns.MR:
		names = append(names, nameField{x.Mr, "bad MR Mr"})
	case *dns.NSAPPTR:
		names = append(names, nameField{x.Ptr, "bad NSAP-PTR Ptr"})
	case *dns.MINFO:
		names = append(names, nameField{x.Rmail, "bad MINFO Rmail"}, nameField{x.Email, "bad MINFO Email"})
	case *dns.TALINK:
		names = append(names, nameField{x.PreviousName, "bad TALINK PreviousName"}, nameField{x.NextName, "bad TALINK NextName"})
	case *dns.KX:
		names = append(names, nameField{x.Exchanger, "bad KX Exchanger"})
	case *dns.RT:
		names = append(names, nameField{x.Host, "bad RT Host"})
	case *dns.LP:
		names = append(names, nameField{x.Fqdn, "bad LP Fqdn"})
	case *dns.PX:
		names = append(names, nameField{x.Map822, "bad PX Map822"}, nameField{x.Mapx400, "bad PX Mapx400"})
	case *dns.HIP:
		for _, s := range x.RendezvousServers {
			names = append(names, nameField{s, "bad HIP RendezvousServers"})
		}
	case *dns.IPSECKEY:
		if x.GatewayType == dns.IPSECGatewayHost {
			names = append(names, nameField{x.GatewayHost, "IPSECKEY invalid gateway host"})
		}
	case *dns.AMTRELAY:
		if x.GatewayType&0x7f == dns.AMTRELAYHost {
			names = append(names, nameField{x.GatewayHost, "AMTRELAY invalid gateway host"})
		}
	}
	return names
}

// refusedName says whether Blood's error is for a name of rr that its
// packer refuses: the field's own message, at that name as written (miekg
// appends the origin, `.`, to a relative one).
func refusedName(rr dns.RR, msg, tok string) bool {
	for _, f := range rrNames(rr) {
		if f.message == msg && (f.name == tok || f.name == tok+".") && (badNameEscape(f.name) || !dns.IsFqdn(f.name)) {
			return true
		}
	}
	return false
}

// emptyHashed says whether rr is an NSEC3 whose next hashed owner text is
// not empty but decodes to no octets (a final group of 1, 3 or 6 base32
// characters, which Go drops).
func emptyHashed(rr dns.RR) bool {
	n, ok := rr.(*dns.NSEC3)
	if !ok || n.NextDomain == "" {
		return false
	}
	b, err := base32.HexEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(n.NextDomain))
	return err == nil && len(b) == 0
}

// readsDirectory says whether msg is Go's error reading a directory that
// a field of c names, as miekg's $INCLUDE gives.
func readsDirectory(c, msg string) bool {
	for _, f := range strings.Fields(c) {
		if msg == "read "+filepath.Clean(f)+": is a directory" {
			return true
		}
	}
	return false
}

// originUsed says whether a name in rr ends with origin, as miekg appends
// it.
func originUsed(rr dns.RR, origin string) bool {
	for _, f := range rrNames(rr) {
		if strings.HasSuffix(f.name, "."+dns.Fqdn(origin)) {
			return true
		}
	}
	return false
}

// zeroFilled says whether miekg's record from the RFC 3597 text c holds
// more RDATA than c declares, its unpack having zeroed the missing fields,
// or ends before a name, which miekg leaves empty and packs as nothing.
// It only applies to text with a `\# len` body, and the only empty
// domain-name field such a record can hold is one its RDATA ended before
// (a presentation name is never empty), so it is used only for Blood's
// "bad RFC3597 Rdata" refusal.
func zeroFilled(c string, rr dns.RR) bool {
	// The lexer drops a carriage return outside quotes, even after a
	// backslash, and braces.
	m := regexp.MustCompile(`\\#\s+(\d+)`).FindStringSubmatch(strings.NewReplacer("\r", "", "(", " ", ")", " ").Replace(c))
	if m == nil {
		return false
	}
	declared, _ := strconv.Atoi(m[1])
	x := new(dns.RFC3597)
	v := reflect.ValueOf(rr).Elem()
	for i := 0; i < v.NumField(); i++ {
		if strings.Contains(v.Type().Field(i).Tag.Get("dns"), "domain-name") && v.Field(i).String() == "" {
			return true
		}
	}
	return x.ToRFC3597(rr) == nil && len(x.Rdata)/2 > declared
}

// platformFloat says whether Blood's record from the LOC text c, packed as
// bloodWire, differs from miekg's rr only in an altitude where miekg is
// platform-dependent: off amd64, a token f of c for which the fused
// f*100+1e7 differs from the unfused one or f*100+1e7+0.5 is 2^63 or more,
// and Blood's altitude is amd64's result for f.
func platformFloat(c string, rr dns.RR, bloodWire string) bool {
	loc, ok := rr.(*dns.LOC)
	if !ok || runtime.GOARCH == "amd64" {
		return false
	}
	wire, err := hex.DecodeString(bloodWire)
	m := new(dns.Msg)
	if err != nil || m.Unpack(wire) != nil || len(m.Extra) != 1 {
		return false
	}
	b, ok := m.Extra[0].(*dns.LOC)
	if !ok {
		return false
	}
	same := *loc
	same.Altitude = b.Altitude
	if w, err := packAnswer(&same); err != nil || w != bloodWire {
		return false
	}
	// The tokens of c, near enough: miekg's lexer drops \r, and a comment
	// (a `;` not escaped) runs to the end of the line.
	var toks []string
	for _, line := range strings.Split(strings.ReplaceAll(c, "\r", ""), "\n") {
		for i := 0; i < len(line); i++ {
			if line[i] == '\\' {
				i++
			} else if line[i] == ';' {
				line = line[:i]
				break
			}
		}
		toks = append(toks, strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(" \t()\"", r) })...)
	}
	for _, tok := range toks {
		f, err := strconv.ParseFloat(strings.TrimRight(tok, "mM"), 64)
		if err != nil {
			continue
		}
		unfused := float64(f*100) + 1e7 + 0.5
		fused := math.FMA(f, 100, 1e7) + 0.5
		amd64 := uint32(0)
		if !math.IsNaN(unfused) && unfused < 1<<63 && unfused >= -(1<<63) {
			amd64 = uint32(int64(unfused))
		}
		if (fused != unfused || unfused >= 1<<63) && b.Altitude == amd64 {
			return true
		}
	}
	return false
}

// rawNameOctet says whether a name of rr holds an octet miekg prints raw
// but Blood escapes (a control octet, a space or a non-ASCII one).
func rawNameOctet(rr dns.RR) bool {
	for _, f := range rrNames(rr) {
		for i := 0; i < len(f.name); i++ {
			if f.name[i] <= ' ' || f.name[i] >= 0x7f {
				return true
			}
		}
	}
	return false
}

// svcbOf is the SVCB RDATA of an SVCB or HTTPS record, else nil.
func svcbOf(rr dns.RR) *dns.SVCB {
	switch x := rr.(type) {
	case *dns.SVCB:
		return x
	case *dns.HTTPS:
		return &x.SVCB
	}
	return nil
}

// bitmapOf is the type bitmap of an NSEC, NSEC3 or CSYNC record, else nil.
func bitmapOf(rr dns.RR) *[]uint16 {
	switch x := rr.(type) {
	case *dns.NSEC:
		return &x.TypeBitMap
	case *dns.NSEC3:
		return &x.TypeBitMap
	case *dns.CSYNC:
		return &x.TypeBitMap
	}
	return nil
}

// reservedMandatory says whether rr is an SVCB or HTTPS record whose
// mandatory list holds key 65535.
func reservedMandatory(rr dns.RR) bool {
	if s := svcbOf(rr); s != nil {
		for _, kv := range s.Value {
			if m, ok := kv.(*dns.SVCBMandatory); ok {
				for _, k := range m.Code {
					if k == 65535 {
						return true
					}
				}
			}
		}
	}
	return false
}

// zeroRdata says whether rr is a typed record with no RDATA set, as miekg
// gives for an RFC 2136 update line without RDATA.
func zeroRdata(rr dns.RR) bool {
	newFn, ok := dns.TypeToRR[rr.Header().Rrtype]
	if !ok {
		return false
	}
	zero := newFn()
	*zero.Header() = *rr.Header()
	return reflect.DeepEqual(zero, rr)
}

// unpacked is rr after a miekg pack and unpack, which is Blood's model: names
// with canonical escapes and a CAA value as octets, not escaped text.
func unpacked(rr dns.RR) dns.RR {
	m := new(dns.Msg)
	m.Extra = []dns.RR{rr}
	wire, err := m.Pack()
	if err != nil {
		return nil
	}
	var u dns.Msg
	if u.Unpack(wire) != nil || len(u.Extra) != 1 {
		return nil
	}
	return u.Extra[0]
}

func TestNewRR(t *testing.T) {
	r := rand.New(rand.NewSource(23))
	corpus := newRRCorpus(r, 1500)
	var cases []string
	cases = append(cases, corpus...)
	cases = append(cases, newRREdges...)
	seeds := append(append([]string{}, corpus[:300]...), newRREdges...)
	for i := 0; i < 4000; i++ {
		cases = append(cases, mutate(r, seeds[r.Intn(len(seeds))]))
	}
	var valid []string
	for _, c := range cases {
		if utf8.ValidString(c) {
			valid = append(valid, c)
		}
	}
	var in strings.Builder
	for _, c := range valid {
		in.WriteString(hex.EncodeToString([]byte(c)) + "\n")
	}
	cmd := oracle(t, "newrr")
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("newrr: %s: %v", out, err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(valid) {
		t.Fatalf("want %d rows got %d", len(valid), len(rows))
	}
	counts := map[string]int{}
	for i, c := range valid {
		for _, e := range judgeNewRR(c, rows[i], counts) {
			t.Error(e)
		}
	}
	for i := range corpus {
		// TKEY prints as a comment, which reads back as no record.
		if f := strings.Split(rows[i], "\t"); f[0] != "ok" || f[3] != "same" && !strings.Contains(corpus[i], "\tTKEY\t") {
			t.Errorf("corpus %q: %s", corpus[i], rows[i])
		}
	}
	t.Logf("%d strings (%d corpus, %d edges, fuzz): %v", len(valid), len(corpus), len(newRREdges), counts)
}

// judgeNewRR judges Blood's new_rr row for c against miekg's NewRR,
// counting the buckets it lands in, and gives the divergences outside them.
func judgeNewRR(c, row string, counts map[string]int) (errs []string) {
	f := strings.Split(row, "\t")
	var blood string
	if f[0] == "err" {
		msg, _ := hex.DecodeString(f[1])
		blood = string(msg)
		if msg, _, _, _, ok := splitError(blood); ok && unsupported(msg) {
			counts["unsupported"]++
			return
		}
	}
	rr, err := dns.NewRR(c)
	switch {
	case err != nil:
		if f[0] != "err" {
			errs = append(errs, fmt.Sprintf("%q: miekg refuses (%v), Blood gives %s", c, err, row))
		} else if blood != err.Error() {
			if bMsg, bTok, bLine, bCol, ok := splitError(blood); ok && bMsg == "$INCLUDE directive not allowed" {
				// new_rr refuses $INCLUDE where miekg's NewRR opens the
				// file (an API.md divergence): at the same file token.
				if _, gTok, gLine, gCol, ok := splitError(err.Error()); ok && strings.HasPrefix(err.Error(), "dns: failed to open `") && gTok == bTok && gLine == bLine && gCol == bCol {
					counts["include refused"]++
					return
				}
				// A directory opens, and miekg fails reading it with
				// Go's bare error.
				if err.Error() == "read "+filepath.Clean(bTok)+": is a directory" {
					counts["include refused"]++
					return
				}
			}
			if bMsg, bTok, _, _, ok := splitError(blood); ok && bMsg == "bad origin name" && badNameEscape(bTok) && readsDirectory(c, err.Error()) {
				// An $INCLUDE origin with a name escape Blood refuses:
				// miekg takes it, opens the directory and fails reading
				// it with Go's bare error.
				counts["name escape first"]++
				return
			}
			bMsg, bTok, bLine, bCol, bOK := splitError(blood)
			_, gTok, gLine, gCol, gOK := splitError(err.Error())
			switch {
			case !bOK || !gOK:
				errs = append(errs, fmt.Sprintf("%q error\n want %s\n  got %s", c, err, blood))
			case strings.HasPrefix(bMsg, "bad RFC3597 Rdata for ") && bTok == gTok && bLine == gLine && bCol == gCol:
				// miekg reports its unpack error for typed RFC 3597 data,
				// at the same token.
				counts["unpack message"]++
			case bMsg == "bad L32 Locator" && isIPv6(bTok) && (gLine > bLine || gLine == bLine && gCol >= bCol):
				// Blood refuses an IPv6 locator (an API.md divergence)
				// before miekg's later error.
				counts["L32 IPv6"]++
			case blood == aplFamilyASCII(err.Error()):
				// Go quotes a non-ASCII family with strconv.Quote, which
				// keeps printable Unicode; Blood escapes all non-ASCII (a
				// API.md divergence).
				counts["APL family not ASCII"]++
			case bMsg == "bad origin name" && (badNameEscape(bTok) || strings.HasSuffix(bTok, "\\")) && strings.HasPrefix(err.Error(), "dns: failed to open `") && gLine == bLine && gCol < bCol:
				// An $INCLUDE origin with a name escape Blood refuses:
				// miekg takes it and fails opening the file, whose
				// token comes first.
				counts["name escape first"]++
			case nameMessages[bMsg] && (badNameEscape(bTok) || strings.HasSuffix(bTok, "\\")) && (gLine > bLine || gLine == bLine && gCol >= bCol ||
				bMsg != "bad owner name" && strings.TrimSpace(gTok) == ""):
				// Blood refuses the name before miekg's later error. That
				// error is at or after Blood's token, or is a missing field
				// miekg reports at the blank before the RDATA.
				counts["name escape first"]++
			default:
				errs = append(errs, fmt.Sprintf("%q error\n want %s\n  got %s", c, err, blood))
			}
		} else {
			counts["refused"]++
		}
	case rr == nil:
		if bMsg, bTok, _, _, ok := splitError(blood); f[0] == "err" && ok && bMsg == "bad origin name" && badNameEscape(bTok) {
			// Blood refuses an $ORIGIN with a name escape (an API.md
			// divergence); miekg takes it, and no record uses it.
			counts["name escape"]++
			return
		}
		if f[0] != "none" {
			errs = append(errs, fmt.Sprintf("%q: miekg gives no record, Blood gives %s", c, row))
		}
		counts["none"]++
	default:
		if fixed := nsec3Lengths(rr); fixed != nil {
			// miekg packs a hash length of 20 whatever the hash
			// decodes to, and a salt length from the salt text's
			// length as a uint8; Blood packs the lengths decoded (a
			// API.md divergence). The rest is judged on the record
			// with those lengths.
			counts["NSEC3 lengths"]++
			rr = fixed
		}
		if fixed := tkeyLengths(rr); fixed != nil {
			// miekg packs TKEY's key and other-data lengths as
			// written; Blood packs the decoded ones (an API.md
			// divergence).
			counts["TKEY lengths"]++
			rr = fixed
		}
		want, perr := packAnswer(rr)
		if f[0] == "err" {
			caa, isCAA := rr.(*dns.CAA)
			bMsg, bTok, _, _, _ := splitError(blood)
			switch {
			case refusedName(rr, bMsg, bTok):
				counts["name escape"]++
			case bMsg == "bad origin name" && badNameEscape(bTok) && originUsed(rr, bTok):
				// As above, for an $ORIGIN miekg appends to a name.
				counts["name escape"]++
			case bMsg == "bad RFC3597 Rdata for "+dns.TypeToString[rr.Header().Rrtype] && zeroFilled(c, rr):
				// RDATA ending between fields: Blood's unpack refuses it,
				// miekg's zeroes the rest (an API.md divergence).
				counts["short RDATA"]++
			case perr != nil && decodeError(bMsg) && strings.HasSuffix(perr.Error(), bMsg):
				// miekg keeps hex and base64 as text and fails to pack
				// it with the same error.
				counts["decoded early"]++
			case decodeError(bMsg) && isTKEY(rr) && tkeyDecodeError(rr) == bMsg:
				// As above, but miekg's pack may fail first on the
				// algorithm name, which it keeps as written.
				counts["decoded early"]++
			case isCAA && !utf8.Valid(unescapeString(caa.Tag)) && (bMsg == "bad CAA Tag" || bMsg == "bad RFC3597 Rdata for CAA"):
				counts["CAA tag not UTF-8"]++
			case bMsg == "bad L32 Locator" && l32IPv6(rr):
				// An IPv6 locator, which miekg packs as 0.0.0.0 (a
				// API.md divergence).
				counts["L32 IPv6"]++
			default:
				errs = append(errs, fmt.Sprintf("%q: miekg parses %q, Blood refuses: %s", c, rr.String(), blood))
			}
			return
		}
		if f[0] != "ok" {
			errs = append(errs, fmt.Sprintf("%q: miekg parses %q, Blood gives %s", c, rr.String(), row))
			return
		}
		if perr != nil {
			want = "packerr"
		}
		platform := platformFloat(c, rr, f[1])
		switch {
		case f[1] == want:
		case (oversized(rr) || amtrelayDiscovery(rr) || tkeyAlgorithmEscape(rr) && perr == nil) && f[1] == "packerr":
			// A salt or next hashed owner over 255 octets, which
			// miekg packs with its length wrapped, or an AMTRELAY
			// gateway with the D bit, which miekg leaves out: Blood
			// refuses to pack either (API.md divergences). With no
			// wire to agree on, only the text is judged.
			if oversized(rr) {
				counts["over 255 octets"]++
			} else if tkeyAlgorithmEscape(rr) {
				// A TKEY algorithm is kept as written, as in miekg, and
				// Blood's pack refuses a name escape miekg's packs.
				counts["TKEY algorithm escape"]++
			} else {
				counts["AMTRELAY D gateway"]++
			}
			if text, _ := hex.DecodeString(f[2]); string(text) != rr.String() && string(text) != canonicalText(rr).String() {
				errs = append(errs, fmt.Sprintf("%q text\n want %q\n  got %q", c, rr.String(), text))
			}
			counts["parsed"]++
			return
		case platform:
			// miekg's LOC altitude depends on the platform's float
			// arithmetic; Blood matches amd64 (an API.md divergence).
			counts["platform float"]++
			counts["parsed"]++
			return
		case tkeyRelative(rr) && perr != nil && f[1] == fqdnTKEYWire(rr):
			// miekg refuses to pack a relative TKEY algorithm name;
			// Blood packs it as absolute, as for any name: the wire
			// miekg packs for the absolute algorithm.
			counts["TKEY relative algorithm"]++
		case rr.Header().Rrtype == dns.TypeOPT && rr.Header().Name != "." && f[1] == "packerr":
			// Blood packs OPT only with the root as owner.
			counts["OPT owner"]++
		case rr.Header().Name == "" && f[1] == "packerr":
			// No owner: miekg packs the empty name as the root.
			counts["empty owner"]++
		case zeroRdata(rr) && strings.HasSuffix(f[1], "0000") && len(f[1]) < len(want):
			// miekg packs the zero fields; Blood an empty RDATA.
			counts["update packs empty"]++
		default:
			errs = append(errs, fmt.Sprintf("%q wire\n want %s\n  got %s", c, want, f[1]))
		}
		// NULL data that is not UTF-8 is a known text divergence (see the
		// API.md): Blood prints it in RFC 3597 form, miekg as raw bytes.
		// The round trip is judged on the unpacked record, Blood's model.
		u := unpacked(rr)
		model := rr
		if u != nil {
			model = u
		}
		if s := svcbOf(rr); s != nil && u != nil {
			// Blood keeps the pairs and mandatory keys in the order
			// written, as miekg's parse does; its unpack sorts them.
			m := dns.Copy(rr)
			m.Header().Name = u.Header().Name
			svcbOf(m).Target = svcbOf(u).Target
			model = m
		}
		if b := bitmapOf(rr); b != nil && u != nil {
			// Blood keeps a type bitmap's types as written, repeats
			// and all, as miekg's parse does; its unpack sorts them
			// and drops repeats.
			m := dns.Copy(u)
			*bitmapOf(m) = append([]uint16(nil), *b...)
			model = m
		}
		null, isNull := rr.(*dns.NULL)
		rawNull := isNull && !utf8.ValidString(null.Data)
		// A TKEY keeps its algorithm as written, unlike its unpacked
		// form, and prints its decoded key and other data in lower
		// case: canonicalText (the "hm\\#ac." edge).
		if text, _ := hex.DecodeString(f[2]); !rawNull && string(text) != rr.String() && (u == nil || svcbOf(rr) != nil || bitmapOf(rr) != nil || string(text) != u.String()) && string(text) != model.String() &&
			(!isTKEY(rr) || string(text) != canonicalText(rr).String()) {
			if u == nil && f[1] == "packerr" {
				// Neither packs it (a string over 255 octets, an empty
				// owner), so miekg's text keeps the escapes as written;
				// Blood's are canonical.
				counts["unpackable text"]++
			} else if _, rest, _ := strings.Cut(rr.String(), "\t"); u == nil && zeroRdata(rr) && strings.HasSuffix(string(text), "\t"+rest) {
				// No RDATA: miekg's zero fields do not unpack (SOA's
				// empty names), so only the owner's escapes differ.
				counts["unpackable text"]++
			} else {
				errs = append(errs, fmt.Sprintf("%q text\n want %q\n  got %q", c, rr.String(), text))
			}
		}
		caa, isCAA := model.(*dns.CAA)
		uri, isURI := model.(*dns.URI)
		if f[3] == "unsupported" {
			counts["reparse unsupported"]++
		} else if isCAA && strings.Contains(caa.Value, "\\") || isURI && strings.Contains(uri.Target, "\\") {
			// The text of a CAA value or URI target octet `\` is
			// ambiguous (miekg prints it bare and its repack reads
			// escapes in the value).
			counts["octet backslash"]++
		} else if _, perr := packAnswer(model); reservedMandatory(model) && f[3] == "differs" && perr != nil && goRoundTrip(model) {
			// A reserved key (65535, from an unknown name) in
			// mandatory prints as nothing, so the reparse loses it.
			// miekg packs 65535 fine, but this record does not pack
			// (a repeated key), so goRoundTrip compares the text,
			// which reads the same.
			counts["mandatory reserved key"]++
		} else if zeroRdata(rr) && f[3] == "differs" && goRoundTrip(model) {
			// No RDATA is the RFC 2136 empty value, whose text is not
			// that value but the zero fields' (an API.md divergence):
			// CERT prints "0 0 0 ", HINFO "" "", and so on.
			counts["empty RDATA reparse"]++
		} else if u == nil && f[1] == "packerr" && f[3] == "same" && rawNameOctet(rr) && !goRoundTrip(model) {
			// Unpackable, so there is no canonical model: miekg's text
			// has a raw octet (a newline, say) in a name, which its
			// lexer does not read back; Blood's text escapes it.
			counts["unpackable text"]++
		} else if emptyHashed(model) && f[3] == "differs" && goRoundTrip(model) {
			// A next hashed owner of 1, 3 or 6 base32 characters
			// decodes to no octets, which Blood prints as nothing (as
			// miekg prints an empty one from the wire), so the reparse
			// reads the type list there. miekg keeps and prints the text.
			counts["empty next hashed"]++
		} else if wantSame := goRoundTrip(model); (f[3] == "same") != wantSame {
			errs = append(errs, fmt.Sprintf("%q: Blood reparses its text %s, miekg same=%v", c, f[3], wantSame))
		}
		counts["parsed"]++
	}
	return errs
}
