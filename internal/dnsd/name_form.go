package dnsd

import (
	"strings"

	"github.com/miekg/dns"
)

// receivedForm writes a name the way the DNS library writes a name it received,
// in lower case, so that one name has one spelling and can be compared as text.
//
// RFC 1035 section 5.1 lets a name be written in several ways: "\108ab", "\lab"
// and "lab" are the same label. The library writes a received byte plainly,
// with a backslash before a character that is special in a zone file, and as
// "\DDD" when it is not printable ASCII. Escapes are read as the library reads
// them when it sends the name. Only ASCII letters have a lower case in DNS.
func receivedForm(name string) string {
	if plainLowerCase(name) {
		return name
	}
	out := make([]byte, 0, len(name)+8)
	for i := 0; i < len(name); {
		if name[i] == '.' {
			out = append(out, '.')
			i++
			continue
		}
		b, size := labelByte(name[i:])
		i += size
		switch {
		case size == 1 && b == '\\':
			// Nothing follows the backslash: the name stays as invalid as it was.
			out = append(out, b)
		case b >= 'A' && b <= 'Z':
			out = append(out, b+'a'-'A')
		case specialInName(b):
			out = append(out, '\\', b)
		case b < ' ' || b > '~':
			out = append(out, '\\', '0'+b/100, '0'+b/10%10, '0'+b%10)
		default:
			out = append(out, b)
		}
	}
	return string(out)
}

// plainLowerCase reports whether a name is already in its received form because
// it holds nothing to lower, to escape or to decode.
func plainLowerCase(name string) bool {
	for i := 0; i < len(name); i++ {
		b := name[i]
		if b != '.' && (b <= ' ' || b > '~' || b >= 'A' && b <= 'Z' || specialInName(b)) {
			return false
		}
	}
	return true
}

// endsWithQuotedDot reports whether the final dot of a name belongs to its last
// label, as in "a\.", instead of completing the name.
func endsWithQuotedDot(name string) bool {
	return strings.HasSuffix(name, ".") && !dns.IsFqdn(receivedForm(name))
}

// labelByte reads the first byte of a label's text, and how many characters
// write it.
func labelByte(text string) (byte, int) {
	if text[0] != '\\' || len(text) == 1 {
		return text[0], 1
	}
	if len(text) >= 4 && isDigit(text[1]) && isDigit(text[2]) && isDigit(text[3]) {
		return (text[1]-'0')*100 + (text[2]-'0')*10 + (text[3] - '0'), 4
	}
	return text[1], 2
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// specialInName reports whether the library writes a backslash before b.
func specialInName(b byte) bool {
	switch b {
	case '.', ' ', '\'', '@', ';', '(', ')', '"', '\\':
		return true
	}
	return false
}
