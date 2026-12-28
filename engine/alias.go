package engine

import (
	"fmt"
	"go/token"
	"slices"
)

// An alias is another name of a library function. It compiles to the same bytecode as
// the permanent name (sym). See claude/alias.md.

const (
	maxAliases     = 255
	maxAliasLength = 255

	// flags at the end of the function's record in the library hash
	descriptorFlagImmutable = byte(0x01)
	descriptorFlagAliases   = byte(0x02)
)

// SameFunction returns true if the two names are equal or name the same
// library function, each by its sym or by an alias.
func (lib *Library[T]) SameFunction(name1, name2 string) bool {
	if name1 == name2 {
		return true
	}
	fd1, found1 := lib.descriptorByName(name1)
	fd2, found2 := lib.descriptorByName(name2)
	return found1 && found2 && fd1 == fd2
}

func (lib *Library[T]) descriptorByName(name string) (*funDescriptor[T], bool) {
	fd, found := lib.funByName[name]
	if !found {
		fd, found = lib.funByAlias[name]
	}
	return fd, found
}

// displayName is the last alias of the function, or the same sym if it has none or
// is not a library function
func (lib *Library[T]) displayName(sym string) string {
	if fd, found := lib.funByName[sym]; found && len(fd.aliases) > 0 {
		return fd.aliases[len(fd.aliases)-1]
	}
	return sym
}

// setAliases gives the function the full list of its aliases. The list is append-only:
// stored sources may use an alias, and they are recompiled each time the library is
// loaded, so removing or moving one would make the library unloadable.
func (lib *Library[T]) setAliases(fd *funDescriptor[T], aliases []string) error {
	if len(aliases) == 0 {
		return nil
	}
	n := len(fd.aliases)
	if len(aliases) < n || !slices.Equal(aliases[:n], fd.aliases) {
		return fmt.Errorf("aliases of '%s' can only be added at the end of the list: existing %v, new %v", fd.sym, fd.aliases, aliases)
	}
	if len(aliases) > maxAliases {
		return fmt.Errorf("function '%s' can't have more than %d aliases", fd.sym, maxAliases)
	}
	if err := lib.checkNewAliases(fd.sym, aliases[n:]); err != nil {
		return err
	}
	for _, alias := range aliases[n:] {
		lib.funByAlias[alias] = fd
	}
	fd.aliases = slices.Clone(aliases)
	return nil
}

// checkNewAliases checks that aliases can be added to the function sym, which itself may
// not be in the library yet
func (lib *Library[T]) checkNewAliases(sym string, aliases []string) error {
	if len(aliases) > maxAliases {
		return fmt.Errorf("function '%s' can't have more than %d aliases", sym, maxAliases)
	}
	for i, alias := range aliases {
		// 'nil' is an identifier but compiles as a literal
		if !token.IsIdentifier(alias) || alias == "nil" {
			return fmt.Errorf("alias '%s' of '%s' is not an identifier", alias, sym)
		}
		if len(alias) > maxAliasLength {
			return fmt.Errorf("alias '%s' of '%s' is longer than %d bytes", alias, sym, maxAliasLength)
		}
		if alias == sym || slices.Contains(aliases[:i], alias) || lib.existsFunction(alias) || lib.isPendingSym(alias) {
			return fmt.Errorf("alias '%s' of '%s': the name is already used", alias, sym)
		}
	}
	return nil
}

// aliasesFromJSON takes the value of the 'alias' key: a string or a list of strings.
// A missing value, an empty string and an empty list mean no aliases.
func aliasesFromJSON(v any) ([]string, error) {
	switch v := v.(type) {
	case nil:
		return nil, nil
	case string:
		if v == "" {
			return nil, nil
		}
		return []string{v}, nil
	case []string:
		return v, nil
	case []any:
		ret := make([]string, len(v))
		for i := range v {
			s, ok := v[i].(string)
			if !ok {
				return nil, fmt.Errorf("alias must be a string or a list of strings, got %v", v)
			}
			ret[i] = s
		}
		return ret, nil
	}
	return nil, fmt.Errorf("alias must be a string or a list of strings, got %v", v)
}

func aliasesToJSON(aliases []string) any {
	switch len(aliases) {
	case 0:
		return nil
	case 1:
		return aliases[0]
	}
	return slices.Clone(aliases)
}
