package engine

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/lunfardo314/easyfl/easyfl_util"
)

// NewLibrary returns an empty Library. The caller is expected to register
// functions via Register / IntroduceUpdate / Upgrade before using the
// library for compile / decompile / eval.
//
// For the canonical base library (embedded functions + base-library.json
// descriptors) use the top-level easyfl.NewBaseLibrary which wires this
// against the easyfl/embed sub-package and the embedded library.json.
func NewLibrary[T any]() *Library[T] {
	return newLibrary[T]()
}

func newLibrary[T any]() *Library[T] {
	return &Library[T]{
		funByName:        make(map[string]*funDescriptor[T]),
		funByAlias:       make(map[string]*funDescriptor[T]),
		funByFunCode:     make(map[uint16]*funDescriptor[T]),
		numEmbeddedShort: FirstEmbeddedShort,
	}
}

func (lib *Library[T]) PrintLibraryStats() {
	h := lib.LibraryHash()
	fmt.Printf(`EasyFL function library (hash: %s):
    number of short embedded: %d out of max %d, remain free %d 
    number of long embedded: %d out of max %d, remain free %d
    number of extended: %d out of max %d, remain free %d
`,
		hex.EncodeToString(h[:]),
		lib.numEmbeddedShort, MaxNumEmbeddedAndReservedShort, MaxNumEmbeddedAndReservedShort-lib.numEmbeddedShort,
		lib.numEmbeddedLong, MaxNumEmbeddedLong, MaxNumEmbeddedLong-lib.numEmbeddedLong,
		lib.numExtended, MaxNumExtendedGlobal, MaxNumExtendedGlobal-lib.numExtended,
	)
}

func (lib *Library[T]) addDescriptor(fd *funDescriptor[T]) {
	lib.funByName[fd.sym] = fd
	lib.funByFunCode[fd.funCode] = fd
	isEmbedded, isShort := fd.isEmbeddedOrShort()
	if isEmbedded {
		if isShort {
			lib.numEmbeddedShort++
		} else {
			lib.numEmbeddedLong++
		}
	} else {
		lib.numExtended++
	}
}

// embedShort embeds short-callable function into the library
func (lib *Library[T]) EmbedShort(sym string, requiredNumPar int, embeddedFun EmbeddedFunction[T], embeddedAs string, description ...string) byte {
	ret, err := lib.embedShortErr(sym, requiredNumPar, embeddedFun, embeddedAs, description...)
	easyfl_util.AssertNoError(err)
	return ret
}

func (lib *Library[T]) embedShortErr(sym string, requiredNumPar int, embeddedFun EmbeddedFunction[T], embeddedAs string, description ...string) (byte, error) {
	if lib.numEmbeddedShort >= MaxNumEmbeddedAndReservedShort {
		return 0, fmt.Errorf("EasyFL: too many embedded short functions: '%s'", sym)
	}
	if lib.existsFunction(sym) {
		return 0, fmt.Errorf("EasyFL: repeating function '%s'", sym)
	}
	if requiredNumPar > 15 {
		return 0, fmt.Errorf("EasyFL: can't be more than 15 parameters: '%s'", sym)
	}
	if requiredNumPar < 0 {
		return 0, fmt.Errorf("EasyFL: short embedded vararg functions are not allowed: '%s", sym)
	}
	dscr := &funDescriptor[T]{
		sym:               sym,
		funCode:           lib.numEmbeddedShort,
		requiredNumParams: requiredNumPar,
		embeddedFun:       embeddedFun,
		embeddedAs:        embeddedAs,
	}
	if len(description) > 0 {
		dscr.description = description[0]
	}
	lib.addDescriptor(dscr)
	{
		codeBytes, err := lib.FunctionCallPrefixByName(sym, byte(requiredNumPar))
		easyfl_util.AssertNoError(err)
		easyfl_util.Assertf(len(codeBytes) == 1, "expected short code")
	}
	return byte(dscr.funCode), nil
}

func (lib *Library[T]) EmbedLong(sym string, requiredNumPar int, embeddedFun EmbeddedFunction[T], embeddedAs string, description ...string) uint16 {
	ret, err := lib.embedLongErr(sym, requiredNumPar, embeddedFun, embeddedAs, description...)
	easyfl_util.AssertNoError(err)
	return ret
}

func (lib *Library[T]) embedLongErr(sym string, requiredNumPar int, embeddedFun EmbeddedFunction[T], embeddedAs string, description ...string) (uint16, error) {
	if lib.numEmbeddedLong > MaxNumEmbeddedLong {
		return 0, fmt.Errorf("EasyFL: too many embedded long functions")
	}
	if lib.existsFunction(sym) {
		return 0, fmt.Errorf("EasyFL: repeating function '%s'", sym)
	}
	if requiredNumPar > 15 {
		return 0, fmt.Errorf("EasyFL: can't be more than 15 parameters")
	}

	dscr := &funDescriptor[T]{
		sym:               sym,
		funCode:           lib.numEmbeddedLong + FirstEmbeddedLong,
		requiredNumParams: requiredNumPar,
		embeddedFun:       embeddedFun,
		embeddedAs:        embeddedAs,
	}
	if len(description) > 0 {
		dscr.description = description[0]
	}
	lib.addDescriptor(dscr)

	{
		// sanity check
		if requiredNumPar < 0 {
			requiredNumPar = 1
		}
		codeBytes, err := lib.FunctionCallPrefixByName(sym, byte(requiredNumPar))
		easyfl_util.AssertNoError(err)
		easyfl_util.Assertf(len(codeBytes) == 2, "expected long code")
	}
	return dscr.funCode, nil
}

// extend extends library with the compiled bytecode
func (lib *Library[T]) Extend(sym string, source string, description ...string) uint16 {
	ret, err := lib.ExtendErr(sym, source, description...)
	if err != nil {
		panic(err)
	}
	return ret
}

// replaceEmbedded replaces an existing embedded function's implementation while preserving its funCode
func (lib *Library[T]) replaceEmbedded(sym string, requiredNumPar int, embeddedFun EmbeddedFunction[T], embeddedAs string, description string) error {
	fd, found := lib.funByName[sym]
	if !found {
		return fmt.Errorf("replaceEmbedded: function '%s' not found", sym)
	}
	if fd.immutable {
		return fmt.Errorf("replaceEmbedded: function '%s' is immutable and cannot be replaced", sym)
	}
	if fd.embeddedAs == "" {
		return fmt.Errorf("replaceEmbedded: function '%s' is not embedded", sym)
	}
	if requiredNumPar > 15 {
		return fmt.Errorf("replaceEmbedded: can't be more than 15 parameters")
	}
	// Enforce numArgs does not change for backward compatible serde
	if fd.requiredNumParams != requiredNumPar {
		return fmt.Errorf("replaceEmbedded: function '%s' numArgs mismatch: existing %d, new %d (must be equal for backward compatibility)",
			sym, fd.requiredNumParams, requiredNumPar)
	}
	// Update the descriptor in place, preserving funCode
	fd.embeddedFun = embeddedFun
	fd.embeddedAs = embeddedAs
	fd.description = description
	return nil
}

// pendingExtendedFunc represents an extended function waiting to be added or replaced
// in a batch operation (used by addExtendedBatch, called from Upgrade and ExtendMany).
type pendingExtendedFunc struct {
	sym         string
	source      string
	description string
	isReplace   bool
	isVararg    bool
	immutable   bool
	aliases     []string // of a new function; an existing one gets them at once
}

// addExtendedBatch processes a batch of extended functions using a multi-phase approach
// that supports forward references between functions in the batch.
// Phase 1: register stubs for new functions; validate replaced ones
// Phase 2: compile all to bytecode, fix numParams
// Phase 3: check for cycles
// Phase 4: build expression trees in topological (dependency) order
func (lib *Library[T]) addExtendedBatch(pending []pendingExtendedFunc) error {
	if len(pending) == 0 {
		return nil
	}

	// ---- Phase 1: introduce stubs for new extended functions; validate replaced ones
	for _, p := range pending {
		if p.isReplace {
			fd := lib.funByName[p.sym]
			if fd.immutable {
				return fmt.Errorf("function '%s' is immutable and cannot be replaced", p.sym)
			}
			if fd.embeddedAs != "" {
				return fmt.Errorf("function '%s' is embedded, not extended", p.sym)
			}
		} else {
			easyfl_util.Assertf(lib.numExtended < MaxNumExtendedGlobal, "too many extended functions")
			dscr := &funDescriptor[T]{
				sym:               p.sym,
				funCode:           lib.numExtended + FirstExtended,
				requiredNumParams: -1, // temporary vararg
			}
			lib.addDescriptor(dscr)
			// before any source is compiled: sources of the batch may use the aliases
			if err := lib.setAliases(dscr, p.aliases); err != nil {
				return err
			}
		}
	}

	// ---- Phase 1.5: pre-determine parameter counts for new functions so that
	// #funcName bytecode prefix references resolve with the correct arity even when
	// the referenced function is defined in a later source within the same batch.
	for _, p := range pending {
		if p.isVararg || p.isReplace {
			continue
		}
		numParam, err := CountParametersFromSource(p.source)
		if err != nil {
			return fmt.Errorf("error counting parameters for '%s': %v", p.sym, err)
		}
		lib.funByName[p.sym].requiredNumParams = numParam
	}

	// ---- Phase 2: compile all pending functions to bytecode
	type compiledInfo struct {
		bytecode []byte
		numParam int
	}
	compiled := make([]compiledInfo, len(pending))
	involvedFunCodes := make([]uint16, len(pending))

	for i, p := range pending {
		src, err := preprocessSource(p.source)
		if err != nil {
			return fmt.Errorf("error preprocessing source for '%s': %v", p.sym, err)
		}
		bytecode, numParam, err := lib.ExpressionSourceToBytecode(src)
		if err != nil {
			return fmt.Errorf("error compiling '%s': %v", p.sym, err)
		}
		if numParam > 15 {
			return fmt.Errorf("can't be more than 15 parameters in '%s'", p.sym)
		}
		compiled[i] = compiledInfo{bytecode: bytecode, numParam: numParam}

		fd := lib.funByName[p.sym]
		involvedFunCodes[i] = fd.funCode

		fd.bytecode = bytecode

		if p.isVararg {
			fd.requiredNumParams = -1
		} else if p.isReplace {
			if fd.requiredNumParams >= 0 && fd.requiredNumParams != numParam {
				return fmt.Errorf("function '%s' numArgs mismatch: existing %d, new %d (must be equal for backward compatibility)",
					p.sym, fd.requiredNumParams, numParam)
			}
		} else {
			fd.requiredNumParams = numParam
		}
	}

	// ---- Phase 3: check for cycles in the call graph
	if err := CheckForCycles(lib, involvedFunCodes); err != nil {
		return err
	}

	// ---- Phase 4: build expression trees in topological order (dependencies first)
	sorted, err := topologicalSortPartialOrder(lib, involvedFunCodes)
	if err != nil {
		return fmt.Errorf("topological sort failed: %v", err)
	}

	fcToIdx := make(map[uint16]int, len(involvedFunCodes))
	for i, fc := range involvedFunCodes {
		fcToIdx[fc] = i
	}

	for _, fc := range sorted {
		idx := fcToIdx[fc]
		p := pending[idx]
		c := compiled[idx]
		fd := lib.funByName[p.sym]

		expr, err := lib.ExpressionFromBytecode(c.bytecode)
		if err != nil {
			return fmt.Errorf("error building expression for '%s': %v", p.sym, err)
		}

		embeddedFun := makeEmbeddedFunForExpression(p.sym, expr)

		fd.embeddedFun = embeddedFun
		fd.source = p.source
		fd.description = p.description

		if p.immutable {
			fd.immutable = true
		}
	}
	return nil
}

// isPendingSym returns true if sym is already in lib.pendingBatch, as a name or as an alias.
func (lib *Library[T]) isPendingSym(sym string) bool {
	for i := range lib.pendingBatch {
		if lib.pendingBatch[i].sym == sym || slices.Contains(lib.pendingBatch[i].aliases, sym) {
			return true
		}
	}
	return false
}

// IntroduceUpdateMany parses EasyFL source containing multiple function definitions
// and appends them to the pending batch for later processing by CommitUpdate.
// Validates against both the library and the current pendingBatch to detect duplicates.
func (lib *Library[T]) IntroduceUpdateMany(source string) error {
	parsed, err := ParseFunctions(source)
	if err != nil {
		return err
	}
	// Validate: no duplicate names within this call, no existing functions, no pending duplicates
	seen := make(map[string]bool, len(parsed))
	for _, pf := range parsed {
		if seen[pf.Sym] {
			return fmt.Errorf("IntroduceUpdateMany: duplicate function name '%s'", pf.Sym)
		}
		seen[pf.Sym] = true
		if lib.existsFunction(pf.Sym) {
			return fmt.Errorf("IntroduceUpdateMany: function '%s' already exists in library", pf.Sym)
		}
		if lib.isPendingSym(pf.Sym) {
			return fmt.Errorf("IntroduceUpdateMany: function '%s' already in pending batch", pf.Sym)
		}
	}
	// Append to pending batch
	for _, pf := range parsed {
		lib.pendingBatch = append(lib.pendingBatch, pendingExtendedFunc{
			sym:      pf.Sym,
			source:   pf.SourceCode,
			isVararg: pf.IsVararg,
		})
	}
	return nil
}

// IntroduceUpdateManyMulti is a variadic version of IntroduceUpdateMany.
// It processes multiple EasyFL source strings sequentially, staging all parsed functions
// into the same pendingBatch.
func (lib *Library[T]) IntroduceUpdateManyMulti(sources ...string) error {
	for _, source := range sources {
		if err := lib.IntroduceUpdateMany(source); err != nil {
			return err
		}
	}
	return nil
}

// CommitUpdate finalizes the pending batch by calling addExtendedBatch,
// then clears the pendingBatch regardless of success or failure.
func (lib *Library[T]) CommitUpdate() error {
	pending := lib.pendingBatch
	lib.pendingBatch = nil
	if len(pending) == 0 {
		return nil
	}
	if err := lib.addExtendedBatch(pending); err != nil {
		return fmt.Errorf("CommitUpdate: %v", err)
	}
	return nil
}

func evalEvalParamFun[T any](paramNr byte) EmbeddedFunction[T] {
	return func(par *CallParams[T]) []byte {
		return par.EvalParam(paramNr)
	}
}

func (lib *Library[T]) ExtendErr(sym string, source string, description ...string) (uint16, error) {
	f, numParam, bytecode, err := lib.CompileExpression(source)
	if err != nil {
		return 0, fmt.Errorf("error while compiling '%s': %v", sym, err)
	}

	easyfl_util.Assertf(lib.numExtended < MaxNumExtendedGlobal, "too many extended functions")

	if lib.existsFunction(sym) {
		return 0, errors.New("repeating symbol '" + sym + "'")
	}
	if numParam > 15 {
		return 0, errors.New("can't be more than 15 parameters")
	}
	embeddedFun := makeEmbeddedFunForExpression(sym, f)
	dscr := &funDescriptor[T]{
		sym:               sym,
		funCode:           lib.numExtended + FirstExtended,
		bytecode:          bytecode,
		requiredNumParams: numParam,
		embeddedFun:       embeddedFun,
		source:            source,
	}
	if len(description) > 0 {
		dscr.description = description[0]
	}
	lib.addDescriptor(dscr)

	{
		// sanity check
		codeBytes, err := lib.FunctionCallPrefixByName(sym, byte(numParam))
		easyfl_util.AssertNoError(err)
		easyfl_util.Assertf(len(codeBytes) == 2, "expected long code")
	}

	return dscr.funCode, nil

}

// ExtendVarargErr extends library with a vararg extended function.
// Unlike ExtendErr, the function will accept any number of arguments at call time.
// The numArgs in the descriptor is set to -1 to indicate vararg.
func (lib *Library[T]) ExtendVarargErr(sym string, source string, description ...string) (uint16, error) {
	f, _, bytecode, err := lib.CompileExpression(source)
	if err != nil {
		return 0, fmt.Errorf("error while compiling vararg '%s': %v", sym, err)
	}

	easyfl_util.Assertf(lib.numExtended < MaxNumExtendedGlobal, "too many extended functions")

	if lib.existsFunction(sym) {
		return 0, errors.New("repeating symbol '" + sym + "'")
	}
	embeddedFun := makeEmbeddedFunForExpression(sym, f)
	dscr := &funDescriptor[T]{
		sym:               sym,
		funCode:           lib.numExtended + FirstExtended,
		bytecode:          bytecode,
		requiredNumParams: -1, // vararg indicator
		embeddedFun:       embeddedFun,
		source:            source,
	}
	if len(description) > 0 {
		dscr.description = description[0]
	}
	lib.addDescriptor(dscr)

	return dscr.funCode, nil
}

func (lib *Library[T]) ExtendMany(source string) error {
	if err := lib.IntroduceUpdateMany(source); err != nil {
		return fmt.Errorf("ExtendMany: %v", err)
	}
	if err := lib.CommitUpdate(); err != nil {
		return fmt.Errorf("ExtendMany: %v", err)
	}
	return nil
}

func (lib *Library[T]) MustExtendMany(source string) {
	if err := lib.ExtendMany(source); err != nil {
		panic(err)
	}
}

// LibraryHash returns hash of the library code and locks library against modifications.
// It is used for consistency checking and compatibility check

func (lib *Library[T]) existsFunction(sym string, localScript ...*LocalScript[T]) bool {
	if _, found := lib.descriptorByName(sym); found {
		return true
	}
	if len(localScript) == 0 {
		return false
	}
	_, found := localScript[0].funByName[sym]
	return found
}

// FunctionByName finds the function by its name or alias. Sym of the result is always the name.
func (lib *Library[T]) FunctionByName(sym string, localScript ...*LocalScript[T]) (*funInfo, error) {
	fd, found := lib.descriptorByName(sym)
	ret := &funInfo{
		Sym: sym,
	}
	if found {
		ret.Sym = fd.sym
		ret.FunCode = fd.funCode
		ret.NumParams = fd.requiredNumParams
		ret.IsEmbedded, ret.IsShort = fd.isEmbeddedOrShort()
	} else {
		if len(localScript) > 0 {
			if fdLoc, foundLocal := localScript[0].funByName[sym]; foundLocal {
				ret.FunCode = fdLoc.funCode
				ret.NumParams = fdLoc.requiredNumParams
				ret.IsLocal = true
			} else {
				ret = nil
			}
		} else {
			ret = nil
		}
	}
	if ret == nil {
		return nil, fmt.Errorf("no such function in the library: '%s'", sym)
	}
	return ret, nil
}

func (fd *funDescriptor[T]) isEmbeddedOrShort() (isEmbedded bool, isShort bool) {
	switch {
	case fd.funCode < FirstEmbeddedLong:
		isEmbedded = true
		isShort = true
	case fd.funCode < FirstExtended:
		isEmbedded = true
		isShort = false
	}
	return
}

func (lib *Library[T]) functionByCode(funCode uint16, localScript ...*LocalScript[T]) (EmbeddedFunction[T], int, string, error) {
	if funCode < FirstLocalFunCode {
		libData := lib.funByFunCode[funCode]
		if libData != nil {
			return libData.embeddedFun, libData.requiredNumParams, libData.sym, nil
		}
	}
	funCodeLocal := funCode - FirstLocalFunCode
	if len(localScript) == 0 || int(funCodeLocal) >= len(localScript[0].funByFunCode) {
		return nil, 0, "", fmt.Errorf("wrong function code %d", funCode)
	}

	libData := localScript[0].funByFunCode[byte(funCodeLocal)]
	if libData == nil {
		return nil, 0, "", fmt.Errorf("wrong local function code %d", funCode)
	}
	return libData.embeddedFun, libData.requiredNumParams, libData.sym, nil
}

func (fi *funInfo) callPrefix(numArgs byte) ([]byte, error) {
	var ret []byte
	if fi.IsShort {
		easyfl_util.Assertf(fi.FunCode > LastEmbeddedReserved, "internal inconsistency: fi.FunCode must be > %d", LastEmbeddedReserved)
		ret = []byte{byte(fi.FunCode)}
	} else {
		if fi.NumParams < 0 {
			// vararg function
			if numArgs > MaxParameters {
				return nil, fmt.Errorf("internal inconsistency: number of arguments must be <= %d", MaxParameters)
			}
		} else {
			if int(numArgs) != fi.NumParams {
				return nil, fmt.Errorf("wrong number of arguments")
			}
		}
		firstByte := FirstByteLongCallMask | (numArgs << 2)
		if !fi.IsLocal {
			// normal long function call 2 bytes
			u16 := (uint16(firstByte) << 8) | fi.FunCode
			//ret = make([]byte, 2)
			ret = makeSmallByteArray(2)
			binary.BigEndian.PutUint16(ret, u16)
		} else {
			easyfl_util.Assertf(fi.FunCode <= FirstLocalFunCode+255 && FirstLocalFunCode <= fi.FunCode, "fi.FunCode <= FirstLocalFunCode+255 && FirstLocalFunCode <= fi.FunCode")
			// local function call 3 bytes
			u16 := (uint16(firstByte) << 8) | FirstLocalFunCode
			//ret = make([]byte, 3)
			ret = makeSmallByteArray(3)
			binary.BigEndian.PutUint16(ret[:2], u16)
			ret[2] = byte(fi.FunCode - FirstLocalFunCode)
		}
	}
	return ret, nil
}

func (lib *Library[T]) FunctionCallPrefixByName(sym string, numArgs byte) ([]byte, error) {
	fi, err := lib.FunctionByName(sym)
	if err != nil {
		return nil, err
	}
	return fi.callPrefix(numArgs)
}

func (lib *Library[T]) NumFunctions() uint16 {
	return lib.numEmbeddedShort + lib.numEmbeddedLong + lib.numExtended
}

// FunctionSymbols returns the symbols of every registered function in
// declaration order (un-sorted; callers that need a specific order should
// sort themselves). Intended for inspection / serialisation by code
// outside the engine package (e.g. the top-level JSON serde helpers).
func (lib *Library[T]) FunctionSymbols() []string {
	ret := make([]string, 0, len(lib.funByName))
	for sym := range lib.funByName {
		ret = append(ret, sym)
	}
	return ret
}

// Clone creates a deep copy of the library. The cloned library can be independently modified
// (e.g. via Upgrade) without affecting the original. If the modification fails, the caller
// simply discards the clone.
// Panics if the clone's hash does not match the original (sanity check).
func (lib *Library[T]) Clone() *Library[T] {
	easyfl_util.Assertf(len(lib.pendingBatch) == 0, "Clone: cannot clone library with pending batch (call CommitUpdate first)")
	ret := &Library[T]{
		funByName:        make(map[string]*funDescriptor[T], len(lib.funByName)),
		funByAlias:       make(map[string]*funDescriptor[T], len(lib.funByAlias)),
		funByFunCode:     make(map[uint16]*funDescriptor[T], len(lib.funByFunCode)),
		numEmbeddedShort: lib.numEmbeddedShort,
		numEmbeddedLong:  lib.numEmbeddedLong,
		numExtended:      lib.numExtended,
		rules:            lib.rules,
	}
	if lib.VersionData != nil {
		ret.VersionData = make([]byte, len(lib.VersionData))
		copy(ret.VersionData, lib.VersionData)
	}
	for funCode, fd := range lib.funByFunCode {
		fdCopy := &funDescriptor[T]{
			sym:               fd.sym,
			funCode:           fd.funCode,
			requiredNumParams: fd.requiredNumParams,
			embeddedFun:       fd.embeddedFun,
			embeddedAs:        fd.embeddedAs,
			source:            fd.source,
			description:       fd.description,
			immutable:         fd.immutable,
			aliases:           slices.Clone(fd.aliases),
		}
		if fd.bytecode != nil {
			fdCopy.bytecode = make([]byte, len(fd.bytecode))
			copy(fdCopy.bytecode, fd.bytecode)
		}
		ret.funByFunCode[funCode] = fdCopy
		ret.funByName[fdCopy.sym] = fdCopy
		for _, alias := range fdCopy.aliases {
			ret.funByAlias[alias] = fdCopy
		}
	}
	// sanity check: hashes must match
	origHash := lib.LibraryHash()
	cloneHash := ret.LibraryHash()
	easyfl_util.Assertf(origHash == cloneHash,
		"Clone: library hash mismatch after deep copy (orig: %x, clone: %x)", origHash, cloneHash)
	return ret
}

func (lib *Library[T]) FunctionNameByCallPrefix(prefix []byte, localScript ...*LocalScript[T]) (sym string, err error) {
	if len(prefix) == 0 {
		err = io.ErrUnexpectedEOF
		return
	}
	// The first byte of inline data of 64 bytes or more also carries the
	// long-call bit, so without this check its first two bytes read as a
	// function code.
	if lib.rules.Strict && prefix[0]&FirstByteDataMask != 0 {
		err = fmt.Errorf("inline data is not a call prefix")
		return
	}
	if prefix[0]&FirstByteLongCallMask == 0 {
		// short call
		if prefix[0] <= LastEmbeddedReserved {
			// this is a param reference
			// eval param reference
			sym = fmt.Sprintf("$%d", prefix[0])
		} else {
			if _, _, sym, err = lib.functionByCode(uint16(prefix[0])); err != nil {
				return
			}
		}
	} else {
		// long call
		if len(prefix) < 2 {
			err = io.ErrUnexpectedEOF
			return
		}
		t := binary.BigEndian.Uint16(prefix[:2])
		idx := t & Uint16LongCallCodeMask
		if idx > FirstLocalFunCode {
			err = fmt.Errorf("wrong call prefix")
			return
		}
		if idx == FirstLocalFunCode {
			// it is a local library call
			if len(localScript) == 0 {
				err = fmt.Errorf("local library not provided")
				return
			}
			if len(prefix) < 3 {
				err = io.ErrUnexpectedEOF
				return
			}
			idx = uint16(FirstLocalFunCode) + uint16(prefix[2])
		}

		if _, _, sym, err = lib.functionByCode(idx, localScript...); err != nil {
			return
		}
	}
	return
}
