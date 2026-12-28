package easyfl

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/lunfardo314/easyfl/engine"
	"github.com/stretchr/testify/require"
)

// upgradeAliasTest applies a JSON update to the library, resolving embedded functions of the base library
func upgradeAliasTest(lib *Library[any], js string) error {
	return UpgradeFromJSON(lib, []byte(js), EmbeddedFunctions(lib))
}

// newAliasTestLib is the base library with two extended functions, 'plain' and 'frozen' (immutable)
func newAliasTestLib(t *testing.T) *Library[any] {
	lib := NewBaseLibrary[any]()
	require.NoError(t, upgradeAliasTest(lib, `{"functions": [
		{"sym": "plain", "numArgs": 2, "source": "concat($0,$1)"},
		{"sym": "frozen", "numArgs": 1, "source": "not($0)", "immutable": true}
	]}`))
	return lib
}

// reload serialises the library to JSON and reads it back, checking the hash
func reload(t *testing.T, lib *Library[any]) *Library[any] {
	ret, err := NewLibraryFromJSON(ToJSON(lib, true, false), EmbeddedFunctions[any])
	require.NoError(t, err)
	require.Equal(t, lib.LibraryHash(), ret.LibraryHash())
	return ret
}

// bytecodeOf compiles an expression
func bytecodeOf(t *testing.T, lib *Library[any], src string) []byte {
	ret, _, err := lib.ExpressionSourceToBytecode(src)
	require.NoError(t, err)
	return ret
}

// The hash of a library without aliases is what it was before aliases were introduced.
func TestAliasHashUnchanged(t *testing.T) {
	const hashBeforeAliases = "86efd216d65141773b3a6709d5a78da3195db3d62c42bd1f601b727bfcdcdad2"
	h := NewBaseLibrary[any]().LibraryHash()
	require.Equal(t, hashBeforeAliases, hex.EncodeToString(h[:]))

	// a missing key and every empty value are the same
	var expected [32]byte
	for i, key := range []string{``, `, "alias": ""`, `, "alias": []`, `, "alias": null`} {
		lib := NewBaseLibrary[any]()
		require.NoError(t, upgradeAliasTest(lib, `{"functions": [{"sym": "plain", "numArgs": 1, "source": "not($0)"`+key+`}]}`))
		if i == 0 {
			expected = lib.LibraryHash()
		}
		require.Equal(t, expected, lib.LibraryHash())
		require.NotContains(t, string(ToJSON(lib, true, false)), `"alias"`)
	}
}

// Every name of a function compiles to the same bytecode; the decompiler shows the last alias.
func TestAliasCompileDecompile(t *testing.T) {
	lib := newAliasTestLib(t)
	plain := bytecodeOf(t, lib, "plain(1,plain(2,3))")
	prefix := bytecodeOf(t, lib, "#plain")
	concat := bytecodeOf(t, lib, "concat(1,2)")

	require.NoError(t, upgradeAliasTest(lib, `{"functions": [
		{"sym": "plain", "replace": true, "alias": ["first", "second"]},
		{"sym": "concat", "replace": true, "alias": "join"}
	]}`))
	for _, lib := range []*Library[any]{lib, reload(t, lib), lib.Clone()} {
		for _, name := range []string{"plain", "first", "second"} {
			require.Equal(t, plain, bytecodeOf(t, lib, name+"(1,"+name+"(2,3))"))
			require.Equal(t, prefix, bytecodeOf(t, lib, "#"+name))
		}
		// embedded vararg function
		require.Equal(t, concat, bytecodeOf(t, lib, "join(1,2)"))

		// nested calls are shown by the last alias too, and the source compiles back
		src, err := lib.DecompileBytecode(plain)
		require.NoError(t, err)
		require.Equal(t, "second(1,second(2,3))", src)
		require.Equal(t, plain, bytecodeOf(t, lib, src))

		// recognising a function goes by the permanent name
		sym, _, _, err := lib.ParseBytecodeOneLevel(plain)
		require.NoError(t, err)
		require.Equal(t, "plain", sym)
		fi, err := lib.FunctionByName("first")
		require.NoError(t, err)
		require.Equal(t, "plain", fi.Sym)

		lib.MustEqual("second(1,2)", "0x0102")
	}
}

func TestSameFunction(t *testing.T) {
	lib := newAliasTestLib(t)
	require.False(t, lib.SameFunction("plain", "second"))
	require.NoError(t, upgradeAliasTest(lib, `{"functions": [{"sym": "plain", "replace": true, "alias": ["first", "second"]}]}`))
	names := []string{"plain", "first", "second"}
	for _, n1 := range names {
		for _, n2 := range names {
			require.True(t, lib.SameFunction(n1, n2))
		}
		require.False(t, lib.SameFunction(n1, "frozen"))
		require.False(t, lib.SameFunction("frozen", n1))
		require.False(t, lib.SameFunction(n1, "unknown"))
	}
	require.True(t, lib.SameFunction("unknown", "unknown"))
	require.False(t, lib.SameFunction("unknown", "unknown1"))
}

// Setting aliases leaves the function alone, and replacing the body leaves the aliases alone.
func TestAliasAndBodyAreIndependent(t *testing.T) {
	lib := newAliasTestLib(t)
	for _, sym := range []string{"plain", "frozen", "concat", "slice"} { // extended, immutable, embedded
		before := *lib.MustFuncDescriptor(sym)
		require.NoError(t, upgradeAliasTest(lib, `{"functions": [{"sym": "`+sym+`", "replace": true, "alias": "`+sym+`New"}]}`))
		after := *lib.MustFuncDescriptor(sym)
		require.Equal(t, sym+"New", after.Alias)
		after.Alias = nil
		require.Equal(t, before, after)
	}
	err := upgradeAliasTest(lib.Clone(), `{"functions": [{"sym": "frozen", "replace": true, "numArgs": 1, "source": "$0"}]}`)
	require.ErrorContains(t, err, "immutable")
	err = upgradeAliasTest(lib.Clone(), `{"functions": [{"sym": "frozen", "replace": true, "numArgs": 1, "source": "$0", "alias": ["frozenNew", "another"]}]}`)
	require.ErrorContains(t, err, "immutable")
	// neither body nor aliases: an error, with or without the empty key
	require.Error(t, upgradeAliasTest(lib.Clone(), `{"functions": [{"sym": "plain", "replace": true}]}`))
	require.Error(t, upgradeAliasTest(lib.Clone(), `{"functions": [{"sym": "plain", "replace": true, "alias": ""}]}`))

	// body without the key
	require.NoError(t, upgradeAliasTest(lib, `{"functions": [{"sym": "plain", "replace": true, "numArgs": 2, "source": "concat($1,$0)"}]}`))
	require.Equal(t, "plainNew", lib.MustFuncDescriptor("plain").Alias)
	lib.MustEqual("plainNew(1,2)", "0x0201")

	// body and aliases together
	require.NoError(t, upgradeAliasTest(lib, `{"functions": [{"sym": "plain", "replace": true, "numArgs": 2, "source": "concat($0,$1,$0)", "alias": ["plainNew", "plainNewer"]}]}`))
	reload(t, lib).MustEqual("plainNewer(1,2)", "0x010201")
}

func TestAliasAppendOnly(t *testing.T) {
	lib := newAliasTestLib(t)
	set := func(lib *Library[any], list string) error {
		return upgradeAliasTest(lib, `{"functions": [{"sym": "plain", "replace": true, "alias": `+list+`}]}`)
	}
	require.NoError(t, set(lib, `["a", "b"]`))
	h := lib.LibraryHash()
	for _, list := range []string{`"a"`, `"b"`, `"c"`, `["b", "a"]`, `["c", "a", "b"]`, `["a", "c", "b"]`} {
		require.ErrorContains(t, set(lib, list), "can only be added at the end")
	}
	// the same list changes nothing
	require.NoError(t, set(lib, `["a", "b"]`))
	require.Equal(t, h, lib.LibraryHash())

	require.NoError(t, set(lib, `["a", "b", "c"]`))
	require.Equal(t, []string{"a", "b", "c"}, reload(t, lib).MustFuncDescriptor("plain").Alias)
}

// A name is used once in the library, as a sym or as an alias.
func TestAliasUniqueness(t *testing.T) {
	lib := newAliasTestLib(t)
	require.NoError(t, upgradeAliasTest(lib, `{"functions": [{"sym": "plain", "replace": true, "alias": "taken"}]}`))

	const ext = `"numArgs": 0, "source": "1"`
	for name, functions := range map[string]string{
		"name of a function":            `{"sym": "frozen", "replace": true, "alias": "plain"}`,
		"name of an embedded function":  `{"sym": "frozen", "replace": true, "alias": "concat"}`,
		"own name":                      `{"sym": "frozen", "replace": true, "alias": "frozen"}`,
		"alias of another function":     `{"sym": "frozen", "replace": true, "alias": "taken"}`,
		"twice in the list":             `{"sym": "frozen", "replace": true, "alias": ["x", "x"]}`,
		"own name, new function":        `{"sym": "x", ` + ext + `, "alias": "x"}`,
		"twice in the list, new":        `{"sym": "x", ` + ext + `, "alias": ["y", "y"]}`,
		"used alias, new function":      `{"sym": "x", ` + ext + `, "alias": "taken"}`,
		"new function named as alias":   `{"sym": "taken", ` + ext + `}`,
		"alias of an earlier new name":  `{"sym": "x", ` + ext + `}, {"sym": "y", ` + ext + `, "alias": "x"}`,
		"new name of an earlier alias":  `{"sym": "x", ` + ext + `, "alias": "y"}, {"sym": "y", ` + ext + `}`,
		"alias twice in the upgrade":    `{"sym": "x", ` + ext + `, "alias": "z"}, {"sym": "y", ` + ext + `, "alias": "z"}`,
		"existing takes a pending one":  `{"sym": "x", ` + ext + `, "alias": "z"}, {"sym": "frozen", "replace": true, "alias": "z"}`,
		"pending takes an existing one": `{"sym": "frozen", "replace": true, "alias": "z"}, {"sym": "x", ` + ext + `, "alias": "z"}`,
	} {
		require.Error(t, upgradeAliasTest(lib.Clone(), `{"functions": [`+functions+`]}`), name)
	}
	// replacing goes by the permanent name
	err := upgradeAliasTest(lib.Clone(), `{"functions": [{"sym": "taken", "replace": true, "numArgs": 2, "source": "$0"}]}`)
	require.ErrorContains(t, err, "use the name 'plain'")
	// other ways to add a function
	require.Error(t, lib.Clone().ExtendMany("func taken : 1"))
	_, err = lib.Clone().ExtendErr("taken", "1")
	require.Error(t, err)
}

func TestAliasWrongValues(t *testing.T) {
	lib := newAliasTestLib(t)
	tooMany := make([]string, 256)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf(`"a%d"`, i)
	}
	for _, v := range []string{
		`5`, `[5]`, `{"a": "b"}`, `[""]`, `["a", ""]`, `"nil"`, `"0x01"`, `"$1"`, `"with space"`, `"a,b"`, `"5"`, `"u64/5"`, `"#concat"`,
		`"` + strings.Repeat("a", 256) + `"`,
		`[` + strings.Join(tooMany, ",") + `]`,
	} {
		require.Error(t, upgradeAliasTest(lib.Clone(), `{"functions": [{"sym": "plain", "replace": true, "alias": `+v+`}]}`), v)
		require.Error(t, upgradeAliasTest(lib.Clone(), `{"functions": [{"sym": "x", "numArgs": 0, "source": "1", "alias": `+v+`}]}`), v)
	}
	// the longest name and the longest list
	require.NoError(t, upgradeAliasTest(lib, `{"functions": [
		{"sym": "plain", "replace": true, "alias": "`+strings.Repeat("a", 255)+`"},
		{"sym": "frozen", "replace": true, "alias": [`+strings.Join(tooMany[:255], ",")+`]}
	]}`))
	reload(t, lib)
}

// Sources may use aliases set in the same upgrade, whatever the order, and the library reads back from JSON.
func TestAliasInSources(t *testing.T) {
	lib := newAliasTestLib(t)
	require.NoError(t, upgradeAliasTest(lib, `{"functions": [
		{"sym": "user", "numArgs": 1, "source": "laterAlias(join($0,1),#laterAlias)"},
		{"sym": "later", "numArgs": 2, "source": "newPlain($0,$1)", "alias": "laterAlias"},
		{"sym": "plain", "replace": true, "alias": "newPlain"},
		{"sym": "concat", "replace": true, "alias": "join"}
	]}`))
	for _, lib := range []*Library[any]{lib, reload(t, lib)} {
		lib.MustEqual("user(5)", "concat(5,1,#later)")
	}
	fromJSON, err := ReadLibraryFromJSON(ToJSON(lib, true, true))
	require.NoError(t, err)
	require.NoError(t, engine.ValidateCompiled[any](fromJSON))
}

// Aliases are covered by the hash: setting, swapping or splitting them differently changes it.
func TestAliasHashed(t *testing.T) {
	hashes := make(map[[32]byte]string)
	for _, functions := range []string{
		``,
		`{"sym": "plain", "replace": true, "alias": "a"}`,
		`{"sym": "plain", "replace": true, "alias": "ab"}`,
		`{"sym": "plain", "replace": true, "alias": ["a", "b"]}`,
		`{"sym": "plain", "replace": true, "alias": ["b", "a"]}`,
		`{"sym": "plain", "replace": true, "alias": "a"}, {"sym": "frozen", "replace": true, "alias": "b"}`,
		`{"sym": "plain", "replace": true, "alias": "b"}, {"sym": "frozen", "replace": true, "alias": "a"}`,
	} {
		lib := newAliasTestLib(t)
		require.NoError(t, upgradeAliasTest(lib, `{"functions": [`+functions+`]}`))
		h := lib.LibraryHash()
		require.NotContains(t, hashes, h, functions)
		hashes[h] = functions
	}

	// a library received with a changed alias does not pass its own hash
	lib := newAliasTestLib(t)
	require.NoError(t, upgradeAliasTest(lib, `{"functions": [{"sym": "plain", "replace": true, "alias": "good"}]}`))
	tampered := strings.Replace(string(ToJSON(lib, true, false)), `"alias":"good"`, `"alias":"evil"`, 1)
	_, err := NewLibraryFromJSON([]byte(tampered), EmbeddedFunctions[any])
	require.ErrorContains(t, err, "hashes do not match")
}

// Changing the clone does not change the original.
func TestAliasClone(t *testing.T) {
	lib := newAliasTestLib(t)
	require.NoError(t, upgradeAliasTest(lib, `{"functions": [{"sym": "plain", "replace": true, "alias": ["a", "b"]}]}`))
	h := lib.LibraryHash()
	clone := lib.Clone()
	require.NoError(t, upgradeAliasTest(clone, `{"functions": [{"sym": "plain", "replace": true, "alias": ["a", "b", "c"]}]}`))
	require.True(t, clone.SameFunction("plain", "c"))
	require.False(t, lib.SameFunction("plain", "c"))
	require.Equal(t, h, lib.LibraryHash())
}
