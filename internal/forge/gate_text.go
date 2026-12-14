package forge

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// neutralizeBotTriggers accepts display data only. Keep URLs, annotation
// paths and the fixed Markdown structure out of this transformation.
func neutralizeBotTriggers(s string) string {
	// Normalize before looking ahead so stripping a control cannot join tokens.
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, s)
	var b strings.Builder
	boundary := true
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		if boundary {
			for _, word := range []string{"atlantis", "bors"} {
				if len(s) > len(word) && strings.EqualFold(s[:len(word)], word) {
					next, _ := utf8.DecodeRuneInString(s[len(word):])
					if unicode.IsSpace(next) || unicode.IsControl(next) {
						b.WriteString(s[:len(word)])
						b.WriteRune('\u2060')
						s = s[len(word):]
						r, n = utf8.DecodeRuneInString(s)
						break
					}
				}
			}
		}
		s = s[n:]
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			r = ' '
		}
		b.WriteRune(r)
		next, _ := utf8.DecodeRuneInString(s)
		if r == '@' && (unicode.IsLetter(next) || unicode.IsDigit(next) || next == '_' || next == '-') {
			b.WriteRune('\u200b')
		}
		if boundary && r == '/' && (next >= 'a' && next <= 'z' || next >= 'A' && next <= 'Z' || next >= '0' && next <= '9' || next == '_' || next == '-') {
			b.WriteRune('\u2060')
		}
		boundary = !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_'
	}
	return b.String()
}

var inlineCodeEscapes = strings.NewReplacer("`", "ʼ", "|", "¦")

func safeInlineCode(s string) string {
	s = inlineCodeEscapes.Replace(neutralizeBotTriggers(s))
	return "`" + s + "`"
}
