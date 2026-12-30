package interop

// TestApiMap checks the docs/API.md API map against miekg v1.1.57 and
// against the Blood source. Every exported identifier of packages dns
// and dnsutil (top-level names, methods, interface methods and struct
// fields) must be covered by a row of a table under an "API map"
// heading; every miekg name a row gives must exist; every `dns.X` a
// Blood cell gives must be declared in the Blood package; and the
// constant and variant rules below must hold, so the map can neither
// miss a name nor invent one on either side.
//
// A row's miekg cell is its first column; a row whose miekg cell is
// empty, or follows one ending in a comma, continues the row above.
// The code spans of the miekg cell name what the row covers:
//
//   - `X`, `X(args)`, `&X{...}`: after a span `T.Y` (or `T.*`) in the
//     same row, the member T.X if T has one; otherwise the top-level
//     X. A lower-case span names something unexported (`errXFR`) and
//     is skipped.
//   - `T.M`: the method, interface method or field M of T.
//   - `T.*`: T and every method and field of T.
//   - `X*`: every exported constant whose name starts with X.
//   - `<RR>`, `<EDNS0>`, `<SVCB>`: every RR type (the values of
//     TypeToRR), EDNS0 option type (a struct with an Option method) or
//     SVCB key type (a struct with a Key method), with its fields and
//     its String, Header, Option and Key methods. Each must have the
//     Blood variant of its name (in dns.Data, dns.EdnsOption or
//     dns.SvcParam: `AAAA` is `Aaaa`, `EDNS0_TCP_KEEPALIVE` is
//     `TcpKeepalive`, `SVCBDoHPath` is `DohPath`), unless a row maps it
//     by name.
//
// Constants are checked by value, from a program that prints miekg's:
//
//   - A Blood cell with `dns.P<NAME>` maps each constant a `X*` span of
//     its row covers to the Blood constant P followed by the rest of the
//     name after X, upper-cased (`Type*`, `dns.<NAME>`: `TypeAAAA` is
//     `dns.AAAA`), unless a row maps that constant by name.
//   - A Blood cell with `dns.<SAME>` maps each constant its row names to
//     the Blood constant of the same name.
//   - A row naming only constants, whose Blood cell names as many Blood
//     constants, maps them in order; naming some other number of Blood
//     constants is an error, unless the row is not ported.
//
// A row whose Blood cell says it is not ported, blocked or not
// applicable must say why after that.

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// miekgAPI is miekg's exported identifiers.
type miekgAPI struct {
	kinds   map[string]string   // name or T.M: func, type, interface, const, var, method, field
	members map[string][]string // T: its exported members, as T.M
	rrTypes []string            // the values of TypeToRR
}

func goList(t *testing.T, pkg string) string {
	out, err := exec.Command("go", "list", "-f", "{{.Dir}}", pkg).Output()
	if err != nil {
		t.Fatalf("go list %s: %v", pkg, err)
	}
	return strings.TrimSpace(string(out))
}

func loadMiekgAPI(t *testing.T) miekgAPI {
	api := miekgAPI{kinds: map[string]string{}, members: map[string][]string{}}
	add := func(name, kind string) {
		if _, ok := api.kinds[name]; ok {
			return
		}
		api.kinds[name] = kind
		if i := strings.IndexByte(name, '.'); i > 0 && !strings.HasPrefix(name, "dnsutil.") {
			api.members[name[:i]] = append(api.members[name[:i]], name)
		}
	}
	for _, pkg := range []string{"github.com/miekg/dns", "github.com/miekg/dns/dnsutil"} {
		dir := goList(t, pkg)
		prefix := ""
		if strings.HasSuffix(pkg, "/dnsutil") {
			prefix = "dnsutil."
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		fset := token.NewFileSet()
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			af, err := parser.ParseFile(fset, f, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			// Generators (package main) are not the API; files for
			// other platforms are, under the same names.
			if af.Name.Name == "main" {
				continue
			}
			for _, decl := range af.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if !d.Name.IsExported() {
						continue
					}
					if d.Recv == nil {
						add(prefix+d.Name.Name, "func")
						continue
					}
					rt := d.Recv.List[0].Type
					if s, ok := rt.(*ast.StarExpr); ok {
						rt = s.X
					}
					if id, ok := rt.(*ast.Ident); ok && id.IsExported() {
						add(prefix+id.Name+"."+d.Name.Name, "method")
					}
				case *ast.GenDecl:
					for _, sp := range d.Specs {
						switch s := sp.(type) {
						case *ast.TypeSpec:
							if !s.Name.IsExported() {
								continue
							}
							switch ty := s.Type.(type) {
							case *ast.StructType:
								add(prefix+s.Name.Name, "type")
								for _, fl := range ty.Fields.List {
									for _, n := range fl.Names {
										if n.IsExported() {
											add(prefix+s.Name.Name+"."+n.Name, "field")
										}
									}
								}
							case *ast.InterfaceType:
								add(prefix+s.Name.Name, "interface")
								for _, m := range ty.Methods.List {
									for _, n := range m.Names {
										if n.IsExported() {
											add(prefix+s.Name.Name+"."+n.Name, "method")
										}
									}
								}
							default:
								add(prefix+s.Name.Name, "type")
							}
						case *ast.ValueSpec:
							for i, n := range s.Names {
								if !n.IsExported() {
									continue
								}
								kind := "const"
								if d.Tok == token.VAR {
									kind = "var"
								}
								add(prefix+n.Name, kind)
								if n.Name == "TypeToRR" && i < len(s.Values) {
									api.rrTypes = typeToRRValues(s.Values[i])
								}
							}
						}
					}
				}
			}
		}
	}
	if len(api.rrTypes) == 0 {
		t.Fatal("no TypeToRR in miekg")
	}
	return api
}

// The types TypeToRR's functions make: `TypeA: func() RR { return new(A) }`.
func typeToRRValues(e ast.Expr) []string {
	var out []string
	ast.Inspect(e, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if f, ok := c.Fun.(*ast.Ident); ok && f.Name == "new" && len(c.Args) == 1 {
				if id, ok := c.Args[0].(*ast.Ident); ok {
					out = append(out, id.Name)
				}
			}
		}
		return true
	})
	return out
}

// The struct types with method m.
func (api miekgAPI) withMethod(m string) []string {
	var out []string
	for ty := range api.members {
		if api.kinds[ty+"."+m] == "method" && api.kinds[ty] == "type" {
			out = append(out, ty)
		}
	}
	sort.Strings(out)
	return out
}

// A group: its types, the Blood enum their variants are in, and the
// prefix their names drop.
type apiGroup struct {
	types   []string
	enum    string
	prefix  string
	methods []string
}

func (api miekgAPI) groups() map[string]apiGroup {
	return map[string]apiGroup{
		"<RR>":    {api.rrTypes, "Data", "", []string{"Header", "String"}},
		"<EDNS0>": {api.withMethod("Option"), "EdnsOption", "EDNS0_", []string{"Option", "String"}},
		"<SVCB>":  {api.withMethod("Key"), "SvcParam", "SVCB", []string{"Key", "String"}},
	}
}

// What a group covers: each type, its fields and its group methods.
func (api miekgAPI) groupMembers(g apiGroup) []string {
	var out []string
	for _, ty := range g.types {
		out = append(out, ty)
		for _, m := range api.members[ty] {
			if api.kinds[m] == "field" || contains(g.methods, m[strings.IndexByte(m, '.')+1:]) {
				out = append(out, m)
			}
		}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if x == y {
			return true
		}
	}
	return false
}

// bloodAPI is what the Blood package declares public.
type bloodAPI struct {
	decls    map[string]bool            // Msg, Msg.pack, A, TsigProvider.Hmac...
	variants map[string]map[string]bool // enum: its variants
	consts   map[string]string          // const: its value
}

var bloodDecl = regexp.MustCompile(`^pub (?:linear |shareable )?(?:fn|struct|enum|const|service|layer|type) (?:dns\.)?([A-Za-z0-9_.]+)`)
var bloodConst = regexp.MustCompile(`^pub const ([A-Z0-9_]+): [a-z0-9]+ = (.+?)\s*(//.*)?$`)
var fieldList = regexp.MustCompile(`\{[^{}]*\}`)

func loadBloodAPI(t *testing.T) bloodAPI {
	api := bloodAPI{decls: map[string]bool{}, variants: map[string]map[string]bool{}, consts: map[string]string{}}
	var files []string
	for _, dir := range []string{"pkg/dns", "pkg/dns/wire", "pkg/dns/zone", "pkg/dns/rr", "pkg/dns/dnssec", "pkg/dns/crypto", "pkg/dns/resolver", "pkg/net", "pkg/dot", "pkg/doh"} {
		in, _ := filepath.Glob("../" + dir + "/*.blood")
		files = append(files, in...)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_tests.blood") || strings.HasSuffix(f, "package.blood") || strings.HasSuffix(f, "workspace.blood") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(src), "\n")
		for i, line := range lines {
			m := bloodDecl.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			api.decls[m[1]] = true
			if c := bloodConst.FindStringSubmatch(line); c != nil {
				api.consts[c[1]] = bloodValue(t, c[2])
			}
			if strings.HasPrefix(line, "pub enum ") {
				api.variants[m[1]] = enumVariants(lines[i:])
			}
		}
	}
	return api
}

// A Blood constant's value as miekg's program prints it: integers in
// decimal, strings unquoted.
func bloodValue(t *testing.T, v string) string {
	if s, err := strconv.Unquote(v); err == nil && strings.HasPrefix(v, `"`) {
		return s
	}
	if a, b, ok := strings.Cut(v, " << "); ok {
		x, err1 := strconv.ParseUint(a, 0, 64)
		y, err2 := strconv.ParseUint(b, 0, 64)
		if err1 == nil && err2 == nil {
			return strconv.FormatUint(x<<y, 10)
		}
	}
	if x, err := strconv.ParseUint(strings.ReplaceAll(v, "_", ""), 0, 64); err == nil {
		return strconv.FormatUint(x, 10)
	}
	return "?" + v
}

// The variants of the enum whose declaration starts lines[0].
func enumVariants(lines []string) map[string]bool {
	var body []string
	for _, l := range lines {
		if s := strings.TrimSpace(l); !strings.HasPrefix(s, "//") {
			body = append(body, l)
		}
		if strings.HasPrefix(l, "}") || (strings.HasPrefix(l, "pub enum") && strings.HasSuffix(strings.TrimSpace(l), "}")) {
			break
		}
	}
	text := strings.Join(body, "\n")
	text = text[strings.IndexByte(text, '{')+1:]
	if i := strings.LastIndexByte(text, '}'); i >= 0 {
		text = text[:i]
	}
	for fieldList.MatchString(text) {
		text = fieldList.ReplaceAllString(text, "")
	}
	out := map[string]bool{}
	for _, part := range regexp.MustCompile(`[,\n]`).Split(text, -1) {
		if p := strings.TrimSpace(part); p != "" {
			out[p] = true
		}
	}
	return out
}

// miekgConsts runs a program that prints every miekg constant's value.
func miekgConsts(t *testing.T, api miekgAPI) map[string]string {
	var names []string
	for n, k := range api.kinds {
		if k == "const" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	dir, err := os.MkdirTemp(".", "_apimap")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	var b strings.Builder
	b.WriteString("package main\n\nimport (\n\t\"fmt\"\n\t\"reflect\"\n\n\t\"github.com/miekg/dns\"\n)\n\n")
	b.WriteString("func p(n string, v any) {\n\tr := reflect.ValueOf(v)\n\tswitch {\n\tcase r.Kind() == reflect.String:\n\t\tfmt.Printf(\"%s=%s\\n\", n, r.String())\n\tcase r.CanInt():\n\t\tfmt.Printf(\"%s=%d\\n\", n, r.Int())\n\tdefault:\n\t\tfmt.Printf(\"%s=%d\\n\", n, r.Uint())\n\t}\n}\n\nfunc main() {\n")
	for _, n := range names {
		fmt.Fprintf(&b, "\tp(%q, dns.%s)\n", n, n)
	}
	b.WriteString("}\n")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("go", "run", "./"+filepath.Base(dir)).CombinedOutput()
	if err != nil {
		t.Fatalf("printing miekg's constants: %v\n%s", err, out)
	}
	values := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		if n, v, ok := strings.Cut(sc.Text(), "="); ok {
			values[n] = v
		}
	}
	if len(values) != len(names) {
		t.Fatalf("%d constant values for %d constants", len(values), len(names))
	}
	return values
}

// apiRow is a row of the docs/API.md API map.
type apiRow struct {
	miekg, blood string
	line         int
}

func readAPIMap(t *testing.T) []apiRow {
	src, err := os.ReadFile("../docs/API.md")
	if err != nil {
		t.Fatal(err)
	}
	var rows []apiRow
	inMap := false
	for i, line := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(line, "#") {
			inMap = strings.HasPrefix(line, "### ") && strings.HasSuffix(line, "API map")
			continue
		}
		if !inMap || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) < 2 {
			continue
		}
		m, b := strings.TrimSpace(cells[0]), strings.TrimSpace(strings.Join(cells[1:], "|"))
		if m == "miekg" || strings.HasPrefix(m, "---") {
			continue
		}
		if n := len(rows); n > 0 && (m == "" || strings.HasSuffix(rows[n-1].miekg, ",")) {
			rows[n-1].miekg = strings.TrimSpace(rows[n-1].miekg + " " + m)
			rows[n-1].blood = strings.TrimSpace(rows[n-1].blood + " " + b)
			continue
		}
		rows = append(rows, apiRow{miekg: m, blood: b, line: i + 1})
	}
	return rows
}

var codeSpan = regexp.MustCompile("`([^`]+)`")
var spanName = regexp.MustCompile(`^&?([A-Za-z_<][A-Za-z0-9_.*>]*)`)
var bloodName = regexp.MustCompile(`^dns\.([A-Za-z0-9_.]*[A-Za-z0-9_])`)
var template = regexp.MustCompile("`dns\\.([A-Z0-9_]*)<NAME>`")
var naMarker = regexp.MustCompile(`^(not ported|blocked|not applicable)`)

// rowCover is what a row covers: names by glob (with the glob's
// prefix), names by name, and the spans that name nothing.
type rowCover struct {
	all     []string
	globbed map[string]string // name: the X of its `X*`
	named   []string          // top-level names and members given by name
	unknown []string
}

func (api miekgAPI) cover(r apiRow) rowCover {
	c := rowCover{globbed: map[string]string{}}
	groups := api.groups()
	context := ""
	for _, m := range codeSpan.FindAllStringSubmatch(r.miekg, -1) {
		sm := spanName.FindStringSubmatch(m[1])
		if sm == nil {
			c.unknown = append(c.unknown, m[1])
			continue
		}
		name := sm[1]
		if name[0] >= 'a' && name[0] <= 'z' && !strings.HasPrefix(name, "dnsutil.") {
			continue // unexported: `errXFR`
		}
		if g, ok := groups[name]; ok {
			c.all = append(c.all, api.groupMembers(g)...)
			continue
		}
		var got []string
		switch {
		case strings.HasSuffix(name, ".*"):
			ty := strings.TrimSuffix(name, ".*")
			if k := api.kinds[ty]; k == "type" || k == "interface" {
				got = append([]string{ty}, api.members[ty]...)
			}
			context = ty
		case strings.HasSuffix(name, "*"):
			p := strings.TrimSuffix(name, "*")
			for n, k := range api.kinds {
				if k == "const" && strings.HasPrefix(n, p) {
					got = append(got, n)
					c.globbed[n] = p
				}
			}
		case strings.Contains(name, ".") && !strings.HasPrefix(name, "dnsutil."):
			if _, ok := api.kinds[name]; ok {
				got = []string{name}
				c.named = append(c.named, name)
			}
			context = name[:strings.IndexByte(name, '.')]
		default:
			if _, ok := api.kinds[context+"."+name]; ok && context != "" {
				got = []string{context + "." + name}
			} else if _, ok := api.kinds[name]; ok {
				got = []string{name}
			}
			c.named = append(c.named, got...)
		}
		if len(got) == 0 {
			c.unknown = append(c.unknown, m[1])
		}
		c.all = append(c.all, got...)
	}
	return c
}

// bloodSpans are the `dns.X` names of a Blood cell, generics dropped.
func bloodSpans(cell string) []string {
	var out []string
	for _, m := range codeSpan.FindAllStringSubmatch(cell, -1) {
		if strings.Contains(m[1], "<") {
			continue // a template: `dns.<NAME>`
		}
		if b := bloodName.FindStringSubmatch(m[1]); b != nil {
			out = append(out, b[1])
		}
	}
	return out
}

func (b bloodAPI) declared(name string) bool {
	if b.decls[name] {
		return true
	}
	// An enum's variant: `dns.Gateway.Ipv4`.
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		return b.variants[name[:i]][name[i+1:]]
	}
	return false
}

// The Blood variant name a group type should have: `EDNS0_TCP_KEEPALIVE`
// is `tcpkeepalive`, compared without case.
func variantKey(s string) string { return strings.ToLower(strings.ReplaceAll(s, "_", "")) }

func TestApiMap(t *testing.T) {
	api := loadMiekgAPI(t)
	blood := loadBloodAPI(t)
	values := miekgConsts(t, api)
	rows := readAPIMap(t)
	covers := make([]rowCover, len(rows))
	byName := map[string]bool{} // given by name in some row
	for i, r := range rows {
		covers[i] = api.cover(r)
		for _, n := range covers[i].named {
			byName[n] = true
		}
	}
	covered := map[string]bool{}
	coveredOnlyNA := map[string]string{} // name: its row's marker
	for i, r := range rows {
		c := covers[i]
		for _, u := range c.unknown {
			t.Errorf("API.md line %d: `%s` names nothing exported by miekg v1.1.57", r.line, u)
		}
		if r.blood == "" {
			t.Errorf("API.md line %d: no Blood name", r.line)
		}
		na := naMarker.FindString(r.blood)
		if na != "" && len(strings.Trim(r.blood[len(na):], " .,;:")) == 0 {
			t.Errorf("API.md line %d: %q gives no reason", r.line, r.blood)
		}
		for _, n := range bloodSpans(r.blood) {
			if !blood.declared(n) {
				t.Errorf("API.md line %d: `dns.%s` is not declared in the Blood package", r.line, n)
			}
		}
		check := func(miekg, bl string) {
			want, ok := values[miekg]
			if !ok {
				t.Errorf("API.md line %d: %s is not a miekg constant", r.line, miekg)
				return
			}
			got, ok := blood.consts[bl]
			if !ok {
				t.Errorf("API.md line %d: %s maps to dns.%s, which Blood does not declare", r.line, miekg, bl)
			} else if got != want {
				t.Errorf("API.md line %d: %s is %s in miekg, dns.%s is %s", r.line, miekg, want, bl, got)
			}
		}
		if tm := template.FindStringSubmatch(r.blood); tm != nil {
			for n, p := range c.globbed {
				if !byName[n] {
					check(n, tm[1]+strings.ToUpper(strings.TrimPrefix(n, p)))
				}
			}
		}
		if strings.Contains(r.blood, "`dns.<SAME>`") {
			for _, n := range c.named {
				check(n, n)
			}
		}
		if na == "" && len(c.named) > 0 && len(c.globbed) == 0 && template.FindString(r.blood) == "" && !strings.Contains(r.blood, "<SAME>") {
			allConst := true
			for _, n := range c.named {
				allConst = allConst && api.kinds[n] == "const"
			}
			var bc []string
			for _, n := range bloodSpans(r.blood) {
				if _, ok := blood.consts[n]; ok {
					bc = append(bc, n)
				}
			}
			if allConst && len(bc) == len(c.named) {
				for j, n := range c.named {
					check(n, bc[j])
				}
			} else if allConst && len(bc) > 0 {
				t.Errorf("API.md line %d: %d miekg constants, %d Blood ones", r.line, len(c.named), len(bc))
			}
		}
		for _, n := range c.all {
			if na == "" {
				covered[n] = true
				delete(coveredOnlyNA, n)
			} else if !covered[n] {
				coveredOnlyNA[n] = na
			}
		}
	}
	// Each group type has its Blood variant, unless mapped by name.
	for name, g := range api.groups() {
		vs := map[string]bool{}
		for v := range blood.variants[g.enum] {
			vs[variantKey(v)] = true
		}
		if len(vs) == 0 {
			t.Errorf("%s: no variants of dns.%s", name, g.enum)
		}
		for _, ty := range g.types {
			if !byName[ty] && !vs[variantKey(strings.TrimPrefix(ty, g.prefix))] {
				t.Errorf("%s %s: no dns.%s variant of that name and no row for it", name, ty, g.enum)
			}
		}
	}
	var missing []string
	for n, k := range api.kinds {
		if _, na := coveredOnlyNA[n]; !covered[n] && !na {
			missing = append(missing, k+" "+n)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%d of %d miekg exports are not in the docs/API.md API map:\n%s", len(missing), len(api.kinds), strings.Join(missing, "\n"))
	}
	kinds := map[string]int{}
	for _, k := range api.kinds {
		kinds[k]++
	}
	markers := map[string]int{}
	for _, na := range coveredOnlyNA {
		markers[na]++
	}
	t.Logf("%d miekg exports (%v) in %d rows: %d mapped, %d without a Blood name (%v); %d RR types",
		len(api.kinds), kinds, len(rows), len(covered), len(coveredOnlyNA), markers, len(api.rrTypes))
}
