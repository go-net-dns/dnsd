package dnsd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestNormalizeName(t *testing.T) {
	for _, tt := range []struct{ name, want string }{
		{"www.example.com", "www.example.com."},
		{"WWW.Example.COM.", "www.example.com."},
		{".", "."},
		{"", "."},
		{`\108ab.example.com.`, "lab.example.com."},
		{`\076ab.example.com.`, "lab.example.com."},
		{`\lab.example.com.`, "lab.example.com."},
		{`\Lab.example.com.`, "lab.example.com."},
		{`a\046b.example.com.`, `a\.b.example.com.`},
		{`a\.b.example.com.`, `a\.b.example.com.`},
		// The added dot is quoted, so this is still not a complete name.
		{`a\`, `a\.`},
		{`a\092b.`, `a\\b.`},
		{"a b.", `a\ b.`},
		{"a@b.", `a\@b.`},
		{"a\tb.", `a\009b.`},
		{"\u00c9.", `\195\137.`},
		{`\195\137.`, `\195\137.`},
		{"\xff.", `\255.`},
		{"_sip._tcp.*.example.com.", "_sip._tcp.*.example.com."},
		{"a..b.", "a..b."},
	} {
		if got := normalizeName(tt.name); got != tt.want {
			t.Errorf("normalizeName(%q) = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// A lone backslash at the end is left alone: nothing tells what it quotes.
func TestReceivedFormKeepsALoneBackslash(t *testing.T) {
	if got := receivedForm(`A\`); got != `a\` {
		t.Errorf(`receivedForm("A\") = %q`, got)
	}
}

// Every question is normalised, and most names have nothing to change.
func TestReceivedFormKeepsAPlainName(t *testing.T) {
	name := "www.example.com."
	if allocs := testing.AllocsPerRun(100, func() { receivedForm(name) }); allocs != 0 {
		t.Errorf("a plain name costs %v allocations, want none", allocs)
	}
}

func TestFQDNInZoneReadsEscapedDots(t *testing.T) {
	for _, tt := range []struct{ name, want string }{
		{`a\.`, `a\..example.com.`},
		{`a\\.`, `a\\.`},
		{"a.", "a."},
		{"a", "a.example.com."},
		{"\u00e9\\.", `\195\169\..example.com.`},
		{"\u00e9\\\\.", `\195\169\\.`},
	} {
		if got := fqdnInZone(tt.name, "example.com."); got != tt.want {
			t.Errorf("fqdnInZone(%q) = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestFQDNInZoneNamesTheZoneItself(t *testing.T) {
	for _, name := range []string{"", " ", "@", " @ "} {
		if got := fqdnInZone(name, "example.com."); got != "example.com." {
			t.Errorf("fqdnInZone(%q) = %q, want the zone", name, got)
		}
	}
}

// asciiSpelling writes the bytes outside ASCII as \DDD and leaves the rest as
// it is: the library miscounts the backslashes that follow such bytes.
func asciiSpelling(name string) string {
	var out strings.Builder
	for i := 0; i < len(name); i++ {
		quoted := name[i] == '\\' && i+1 < len(name)
		if quoted {
			i++
		}
		switch {
		case name[i] >= 0x80:
			fmt.Fprintf(&out, `\%03d`, name[i])
		case quoted:
			out.WriteByte('\\')
			out.WriteByte(name[i])
		default:
			out.WriteByte(name[i])
		}
	}
	return out.String()
}

// A name is compared in the spelling it has once sent and received.
func FuzzNormalizeName(f *testing.F) {
	for _, name := range []string{
		"", ".", "www.Example.com", `\108ab.example.com.`, `\L.`, `a\.b.`, `a\`, `a\0`, `a\25`, `a\999.`,
		`\\.`, `\\\..`, "a b@c;d(e)f\"g'h.", "\u00c9t\u00e9.", "\xff\x00\x7f.", "a..b", "..",
	} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		got := normalizeName(name)
		if !dns.IsFqdn(got) {
			// The added dot is quoted. The library sends no label for it.
			if !strings.HasSuffix(name, `\`) {
				t.Fatalf("normalizeName(%q) = %q, not a complete name", name, got)
			}
			return
		}
		complete := asciiSpelling(name)
		if !dns.IsFqdn(complete) {
			complete += "."
		}
		wire := make([]byte, 256)
		end, err := dns.PackDomainName(complete, wire, 0, nil, false)
		if err != nil {
			if _, err := dns.PackDomainName(got, wire, 0, nil, false); err == nil {
				t.Fatalf("%q cannot be sent, but %q can", name, got)
			}
			return
		}
		received, _, err := dns.UnpackDomainName(wire[:end], 0)
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		want := []byte(received)
		for i, b := range want {
			if b >= 'A' && b <= 'Z' {
				want[i] = b + 'a' - 'A'
			}
		}
		if got != string(want) {
			t.Fatalf("normalizeName(%q) = %q, but it is received as %q", name, got, want)
		}
		if again := normalizeName(got); again != got {
			t.Fatalf("%q gives %q, then %q", name, got, again)
		}
	})
}

// A zone and a record written with escapes answer, like any other.
func TestEscapedNamesAnswer(t *testing.T) {
	dir := fullConfigDir(t)
	config := `record "\\119ww" {
  type = "A"
  ip   = "192.0.2.77"
}
zone "\\108ab.example.net." {
  records = ["\\119ww"]
}
`
	if err := os.WriteFile(filepath.Join(dir, "escaped.hcl"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"www.lab.example.net.", `\119ww.\108ab.example.net.`, "WWW.LAB.example.net."} {
		got := ask(t, cfg, dns.Question{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET})
		if len(got.Answer) != 1 {
			t.Errorf("%s: code %s, answer %v, want one address", name, dns.RcodeToString[got.Rcode], got.Answer)
		}
	}
}
