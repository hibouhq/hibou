package license

import (
	"strings"
	"unicode"
)

// SPDX license expressions are a real grammar, not a bag of words. Stated
// bottom-up, so precedence reads in the order the parser applies it:
//
//	term        := "(" expression ")" | id [ "WITH" id ]
//	conjunction := term ( "AND" term )*
//	disjunction := conjunction ( "OR" conjunction )*
//	expression  := disjunction
//
// The distinction is load-bearing for a policy gate. "MIT OR GPL-3.0-only" is
// dual-licensed — a consumer picks MIT and copyleft never applies. "MPL-2.0 AND
// MIT" means both obligations apply at once, so a copyleft-denying policy must
// fail it. Flattening the two into one list makes the gate silently under-block,
// and AND-expressions are common in real SBOMs (this repo's own apko SBOM emits
// "MPL-2.0 AND MIT").

const (
	maxExpressionBytes = 4096
	maxExpressionDepth = 32
	opAnd              = "AND"
	opOr               = "OR"
)

// exprNode is either a leaf id (exprID) or an operator with children (exprOp).
type exprNode interface{ isExprNode() }

type exprID struct{ raw string }

// Keep malformed input separate from valid operands. A partial expression
// cannot be evaluated as an OR choice or select a notice alternative.
type exprUnparsed struct{ raw string }

type exprOp struct {
	op       string
	children []exprNode
}

func (exprID) isExprNode()       {}
func (exprUnparsed) isExprNode() {}
func (exprOp) isExprNode()       {}

// parseExpression turns one license entry into a tree. Entries with no SPDX
// operator are returned whole rather than tokenized, so a free-form name like
// "SEE LICENSE IN LICENSE.txt" stays one unrecognized id instead of decaying
// into four meaningless words.
func parseExpression(expression string) exprNode {
	trimmed := strings.TrimSpace(expression)
	if trimmed == "" {
		return exprID{}
	}
	if len(trimmed) > maxExpressionBytes || strings.ContainsAny(trimmed, "/,;") {
		return exprUnparsed{raw: trimmed}
	}
	if !hasOperator(trimmed) {
		return exprID{raw: trimmed}
	}
	parser := &exprParser{tokens: tokenize(trimmed)}
	node := parser.parseOr()
	if parser.invalid {
		return exprUnparsed{raw: trimmed}
	}
	// Unconsumed tokens mean the grammar stopped early — a term followed by
	// anything that is not AND/OR ends the parse and the remainder is dropped.
	// That silently discards operands: "MIT License AND GPL-3.0-only" parses as
	// MIT alone. Anything not fully consumed is treated as not understood.
	if parser.pos < len(parser.tokens) {
		return exprUnparsed{raw: trimmed}
	}
	return node
}

// hasOperator reports whether the entry uses SPDX expression syntax at all.
func hasOperator(expression string) bool {
	if strings.ContainsAny(expression, "()") {
		return true
	}
	for _, field := range strings.Fields(expression) {
		switch strings.ToUpper(field) {
		case opAnd, opOr, "WITH":
			return true
		}
	}
	return false
}

// tokenize splits on whitespace and makes parentheses standalone tokens, so
// "(MPL-2.0 AND MIT)" parses without relying on the author spacing them out.
func tokenize(expression string) []string {
	tokens := make([]string, 0, 8)
	var current strings.Builder
	flush := func() {
		if current.Len() > 0 {
			tokens = append(tokens, current.String())
			current.Reset()
		}
	}
	for _, r := range expression {
		switch {
		case r == '(' || r == ')':
			flush()
			tokens = append(tokens, string(r))
		case unicode.IsSpace(r):
			flush()
		default:
			current.WriteRune(r)
		}
	}
	flush()
	return tokens
}

type exprParser struct {
	tokens  []string
	pos     int
	depth   int
	invalid bool
}

func (p *exprParser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos]
}

func (p *exprParser) next() string {
	token := p.peek()
	if token != "" {
		p.pos++
	}
	return token
}

func (p *exprParser) parseOr() exprNode {
	children := []exprNode{p.parseAnd()}
	for strings.EqualFold(p.peek(), opOr) {
		p.next()
		children = append(children, p.parseAnd())
	}
	if len(children) == 1 {
		return children[0]
	}
	return exprOp{op: opOr, children: children}
}

func (p *exprParser) parseAnd() exprNode {
	children := []exprNode{p.parseTerm()}
	for strings.EqualFold(p.peek(), opAnd) {
		p.next()
		children = append(children, p.parseTerm())
	}
	if len(children) == 1 {
		return children[0]
	}
	return exprOp{op: opAnd, children: children}
}

func (p *exprParser) parseTerm() exprNode {
	if p.peek() == "(" {
		if p.depth >= maxExpressionDepth {
			p.invalid = true
			return exprID{}
		}
		p.next()
		p.depth++
		node := p.parseOr()
		p.depth--
		if p.next() != ")" {
			p.invalid = true
		}
		return node
	}
	id := p.next()
	if id == "" || id == ")" || isKeyword(id) {
		p.invalid = true
		return exprID{}
	}
	if strings.EqualFold(p.peek(), "WITH") {
		p.next()
		exception := p.next()
		if exception == "" || exception == "(" || exception == ")" || isKeyword(exception) {
			p.invalid = true
			return exprID{}
		}
		id += " WITH " + exception
	}
	return exprID{raw: id}
}

func isKeyword(token string) bool {
	switch strings.ToUpper(token) {
	case opAnd, opOr, "WITH":
		return true
	}
	return false
}

// NormalizeID canonicalizes one license id for grouping and display: collapsed
// whitespace, stripped wrapping parens, canonical keyword casing. Without it
// "MIT", "(MIT)" and "mit" count as three distinct licenses in any aggregate.
func NormalizeID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) > maxExpressionBytes {
		return id
	}
	if !strings.ContainsAny(id, "()") && !strings.ContainsFunc(id, unicode.IsSpace) {
		if isKeyword(id) {
			return strings.ToUpper(id)
		}
		return canonicalAtom(id)
	}
	normalized := strings.Join(strings.Fields(id), " ")
	if strings.Contains(normalized, "(") {
		depth := 0
		for _, c := range normalized {
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth > maxExpressionDepth || depth < 0 {
				return normalized
			}
		}
		if depth != 0 {
			return normalized
		}
	}
	for strings.HasPrefix(normalized, "(") && strings.HasSuffix(normalized, ")") && len(normalized) > 2 {
		// Only strip when the leading "(" is genuinely closed by the TRAILING
		// ")". For sibling groups — "(MIT OR Apache-2.0) AND (AGPL-3.0-only)" —
		// the first paren closes mid-string, and stripping the outer characters
		// produces unbalanced text that reparses to its first term alone,
		// silently dropping the denied operand.
		if !outerParensWrap(normalized) {
			break
		}
		normalized = strings.TrimSpace(normalized[1 : len(normalized)-1])
	}
	fields := strings.Fields(normalized)
	for i, field := range fields {
		atom := strings.Trim(field, "()")
		replacement := canonicalAtom(atom)
		if isKeyword(atom) {
			replacement = strings.ToUpper(atom)
		}
		if replacement != atom {
			fields[i] = strings.Replace(field, atom, replacement, 1)
		}
	}
	return strings.Join(fields, " ")
}

// outerParensWrap reports whether the first character's parenthesis is the one
// closed by the last character, i.e. whether the whole string is one group.
func outerParensWrap(value string) bool {
	depth := 0
	for i, r := range value {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				// Closed before the end: these are sibling groups, not a wrapper.
				return i == len(value)-1
			}
		}
	}
	return false
}

// NormalizeIDs canonicalizes a component's license list: each entry normalized,
// blanks dropped, duplicates removed, original order kept. Every surface that
// displays or compares licenses must go through this, or the same component
// renders different pills depending on which endpoint served it.
func NormalizeIDs(licenses []string) []string {
	return NormalizeSourceLicenses("", "", licenses)
}
