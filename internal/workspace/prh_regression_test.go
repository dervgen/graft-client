package workspace

import "testing"

func TestEscapeMDCodeTableCellNoDoubleEscapeAndEscapesBackslash(t *testing.T) {
	if got := escapeMDCodeTableCell("a`b|<c>\\"); got != `a'b\|<c>\\` {
		t.Fatalf("escapeMDCodeTableCell = %q, want %q", got, `a'b\|<c>\\`)
	}
	if got := escapeMDTableCell(`x\|y`); got != `x\\\|y` {
		t.Fatalf("escapeMDTableCell = %q, want %q", got, `x\\\|y`)
	}
}
