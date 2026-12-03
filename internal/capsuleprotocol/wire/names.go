package wire

import (
	"strings"
	"unicode"
)

// DeceptiveRune reports a character a person does not see but that changes
// how the text around it shows: C0 and C1 controls, format characters
// (category Cf: bidi embeddings, overrides, isolates and marks, zero-width
// characters, the byte-order mark) and the line and paragraph separators. A
// name such as "invoice" U+202E "fdp.exe" shows as "invoiceexe.pdf".
func DeceptiveRune(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// ValidFileName accepts the name of a new file a person will see: a valid
// attachment name (ValidAttachmentName) without a deceptive character, that
// ends with neither a dot nor a space, and that is not a device name Windows
// reserves (CON, PRN, AUX, NUL, COM1 to COM9, LPT1 to LPT9, in any case,
// with or without an extension). Names stored under the older rule stay
// readable: ValidAttachmentName still accepts them.
func ValidFileName(n string) bool {
	if !ValidAttachmentName(n) || strings.IndexFunc(n, DeceptiveRune) >= 0 || strings.HasSuffix(n, ".") || strings.HasSuffix(n, " ") {
		return false
	}
	return !windowsDevice(n)
}

// windowsDevice reports a name whose part before the first dot, without
// trailing spaces, is a device name of Windows.
func windowsDevice(n string) bool {
	base, _, _ := strings.Cut(n, ".")
	base = strings.TrimRight(base, " ")
	if len(base) != 3 && len(base) != 4 {
		return false
	}
	upper := []byte(base)
	for i, c := range upper {
		if c >= 'a' && c <= 'z' {
			upper[i] = c - 'a' + 'A'
		}
	}
	switch s := string(upper); {
	case s == "CON" || s == "PRN" || s == "AUX" || s == "NUL":
		return true
	case len(s) == 4 && (s[:3] == "COM" || s[:3] == "LPT"):
		return s[3] >= '1' && s[3] <= '9'
	}
	return false
}
