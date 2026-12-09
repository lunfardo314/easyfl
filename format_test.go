package easyfl

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// FormatSource keeps the meaning: every source of the base library, formatted at several widths,
// compiles to the bytecode the library holds for it. A call that fits stays on one line, a longer
// one gets one argument per line, indented by depth, and comments and whitespace are dropped.
func TestFormatSource(t *testing.T) {
	lib := NewBaseLibrary[any]()
	var parsed struct {
		Functions []struct {
			Sym, Source, Bytecode string
		}
	}
	if err := json.Unmarshal([]byte(baseLibraryDefinitions), &parsed); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range parsed.Functions {
		if f.Source == "" {
			continue
		}
		want, err := hex.DecodeString(f.Bytecode)
		if err != nil {
			t.Fatal(err)
		}
		for _, width := range []int{0, 20, 80, 1000} {
			out, err := FormatSource(f.Source, width)
			if err != nil {
				t.Fatalf("%s at width %d: %v", f.Sym, width, err)
			}
			got, _, err := lib.ExpressionSourceToBytecode(strings.Join(strings.Fields(out), ""))
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s at width %d: %q compiles to %x (%v), want %x", f.Sym, width, out, got, err, want)
			}
		}
		n++
	}
	if n == 0 {
		t.Fatal("no function with a source in the base library")
	}

	src := "if(lessThan(uint8Bytes(slotOfInputByIndex(selfOutputIndex)),uint8Bytes(u64/357000)),constBurnedAmount,u64/0) // a comment"
	out, err := FormatSource(src, 42)
	if err != nil {
		t.Fatal(err)
	}
	want := `if(
  lessThan(
    uint8Bytes(
      slotOfInputByIndex(selfOutputIndex)
    ),
    uint8Bytes(u64/357000)
  ),
  constBurnedAmount,
  u64/0
)`
	if out != want {
		t.Errorf("formatted:\n%s\nwant:\n%s", out, want)
	}
	if out, _ := FormatSource("concat( $0 , 0x01 )", 80); out != "concat($0,0x01)" {
		t.Errorf("short call: %q", out)
	}
	if _, err := FormatSource("concat($0,0x01", 80); err == nil {
		t.Error("unbalanced parenthesis accepted")
	}
}
