# Aliases for library functions

> **BUILT** 2026-12-28, code in `engine/alias.go`, tests in `alias_test.go`. A library function may carry other names, its aliases, so that it can be given a better name without breaking anything that uses the old one.

## 1. Why

Bytecode identifies a function by its code, but its name (`sym`) is still fixed for good: it is part of the library hash, existing source text uses it, and host code recognises functions by it. An upgrade can replace a function's body but not its name, so names go stale.

## 2. The rule

A function has one permanent name, `sym`, and up to 255 **aliases**.

- **Compiling:** `sym` and every alias give the same bytecode, also in the prefix form `#name`.
- **Uniqueness:** all symbols and aliases of the library are unique together: a name is used once, whether as a `sym` or as an alias.
- **Append only:** an alias is added at the end of the list. It is never removed, moved to another function or put in another place in the list.
- **Syntax:** an alias is an identifier, by the same check as a function name in source, and at most 255 bytes long. `nil` is refused, since it compiles as a literal.
- **Decompiling:** bytecode turned back into source shows the last alias in the list, or `sym` if there is none. The result compiles back to the same bytecode.
- **`sym` never changes.** `ParseBytecodeOneLevel`, by which hosts recognise a function, always returns `sym`.
- **Comparing names:** host code asks the library instead of comparing strings:

  ```go
  // SameFunction returns true if the two names are equal or name the same
  // library function, each by its sym or by an alias.
  func (lib *Library[T]) SameFunction(name1, name2 string) bool
  ```

  For example `lib.SameFunction(sym, "sigLock")` when recognising a lock. The answer depends on the library version: one from before the alias was set does not know it. Host code should therefore give the original name, which every version knows.
- An alias takes no function code.

## 3. The JSON key `alias`

One value or a list:

```json
{ "sym": "oldName", "alias": "newName", ... }
{ "sym": "oldName", "alias": ["newName", "anotherName"], ... }
```

A missing key, an empty string and an empty list all mean the same: no aliases are specified. That is a no-op. `ToJSON` omits the key for a function without aliases, writes one alias as a string and several as a list.

## 4. Setting aliases in an upgrade

A new function may come with the key. For an existing function the key is given in an entry with `replace: true`:

```json
{ "sym": "oldName", "replace": true, "alias": "newName" }
```

- **An entry with `alias` and neither `source` nor `embeddedAs`** changes only the aliases. Body, description, number of arguments and `immutable` stay, and `numArgs` in the entry is ignored. It works for embedded and extended functions, and for `immutable` ones, since their behaviour does not change. An entry with `replace` and none of the three keys is an error, as before. The entry names the function by `sym`, not by an alias.
- **An entry that replaces the body** may carry the key too. Without the key, the function keeps its aliases.
- **The entry gives the full list:** the aliases the function already has, in their order, then the new ones. Anything else is refused.
- **Why nothing is removed or moved:** a library is compiled from its sources each time it is loaded from JSON. If a stored source used a removed alias, the library would no longer load; if the alias had moved, the source would compile to something else and the hash check would fail.
- Sources in the same upgrade may use the new aliases, in any order.

## 5. The library hash

**A library without aliases keeps its hash.** Taking in the new `easyfl` therefore changes nothing for an existing library.

**Aliases that are set are hashed.** A program that receives a library from an untrusted party can check only what the hash covers. If aliases were outside it, that party could swap two of them, and the receiver would compile a different function from the one written in the source.

**Encoding.** Before aliases each function's record ended with one byte, 0 or 1, for `immutable`. The byte is now a set of flags: bit 0 is `immutable`; bit 1 means that aliases follow, as one byte with their number, then each as a length byte and the name, in the order of the list. Without aliases the record is the same as before, byte for byte, and the two forms cannot be confused.

## 6. Changes in the code

| Place | Change |
|-------|--------|
| `FuncDescriptorJSON` | field for `alias`, accepting a string or a list. `engine` must stay free of `encoding/json` |
| `funDescriptor` | the list of aliases |
| `funDescriptor.write` | section 5 |
| `Library` | a map from alias to function beside `funByName`. Not in `funByName` itself: `FunctionSymbols` and `ToJSON` list that map and would show the function twice |
| `existsFunction`, `FunctionByName` | look in both maps; `FunctionByName` returns the function's `sym`, not the name asked for |
| `isPendingSym`, `IntroduceUpdateMany` | names and aliases waiting in the batch count as used |
| `IntroduceUpdate`, `addExtendedBatch` | section 4; aliases are registered before any source of the batch is compiled |
| `Clone`, `MustFuncDescriptor` | copy the aliases |
| `DecompileBytecode` | shows the last alias, for nested calls too. `ExpressionToSource` has no access to the library and shows `sym` |
| `ParseBytecodeOneLevel` | unchanged, returns `sym` |
| `SameFunction` | new, section 2 |

**Local scripts** look up library names first, so a new alias can hide a function of the same name in a script's source. A new library function does the same. Compiled scripts are not affected.

**Older `easyfl`** ignores the key. It computes a different hash for a library with aliases and refuses it, so every program that loads such a library must be updated first.

## 7. Tests

- The hash of the base library is the same before and after the change; a missing key, `""` and `[]` give the same hash.
- `sym` and each alias compile to the same bytecode, `#name` included. It decompiles to the last alias, nested calls included, and that source compiles back to the same bytecode.
- `ParseBytecodeOneLevel` returns `sym` for a function with aliases.
- `SameFunction` is true for any two names of one function, in either order, and for equal strings; false for names of different functions and for an unknown name against a known one.
- A name already used is refused, as a `sym` or as an alias, within one upgrade and across upgrades. So is an alias that is not an identifier.
- An entry with only `alias` leaves the bytecode of an embedded, an extended and an immutable function alone; replacing the body of an immutable function is still refused; replacing a body without the key keeps the aliases.
- A list that drops, reorders or inserts before an existing alias is refused.
- JSON in both forms reads back to the same library and hash, also when stored sources use aliases.
- Two libraries that differ only in an alias have different hashes.
- `Clone` keeps the aliases, and changing the clone does not change the original.
