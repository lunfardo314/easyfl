package engine

import (
	"strings"
)

// FormatSource pretty-prints an EasyFL expression: comments and whitespace are dropped, and a call
// that does not fit in width characters at its depth is broken into one argument per line, each
// indented two spaces deeper than the call, the closing parenthesis on its own line. A call that
// fits stays on one line. The result parses back to the same expression.
func FormatSource(src string, width int) (string, error) {
	clean, err := preprocessSource(src)
	if err != nil {
		return "", err
	}
	e, err := parseExpression[any](clean)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	formatExpression(&b, e, 0, width)
	return b.String(), nil
}

func formatExpression(b *strings.Builder, e *parsedExpression[any], depth, width int) {
	flat := flatExpression(e)
	if len(e.params) == 0 || 2*depth+len(flat) <= width {
		b.WriteString(flat)
		return
	}
	b.WriteString(e.sym)
	b.WriteString("(")
	for i, p := range e.params {
		b.WriteString("\n")
		b.WriteString(strings.Repeat("  ", depth+1))
		formatExpression(b, p, depth+1, width)
		if i < len(e.params)-1 {
			b.WriteString(",")
		}
	}
	b.WriteString("\n")
	b.WriteString(strings.Repeat("  ", depth))
	b.WriteString(")")
}

func flatExpression(e *parsedExpression[any]) string {
	if len(e.params) == 0 {
		return e.sym
	}
	args := make([]string, len(e.params))
	for i, p := range e.params {
		args[i] = flatExpression(p)
	}
	return e.sym + "(" + strings.Join(args, ",") + ")"
}
