module blood-dns/interop

// Kept under 1.24 on purpose: with a go 1.23 main module, Go 1.24+
// toolchains default GODEBUG rsa1024min=0, so crypto/rsa (and miekg's
// Verify) takes RSA keys under 1024 bits, as miekg's RFC 3110 minimum
// and Blood do. Recent Go 1.23.x patch releases reject them outright;
// CI pins Go 1.26.
go 1.23

require github.com/miekg/dns v1.1.57

require (
	golang.org/x/mod v0.12.0 // indirect
	golang.org/x/net v0.17.0 // indirect
	golang.org/x/sys v0.13.0 // indirect
	golang.org/x/tools v0.13.0 // indirect
)
