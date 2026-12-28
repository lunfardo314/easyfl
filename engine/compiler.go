package engine

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"go/token"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode"

	"github.com/lunfardo314/easyfl/easyfl_util"
)

// FunParsed is an interim representation of the source code
type FunParsed struct {
	Sym        string
	SourceCode string
	IsVararg   bool
}

// parsedExpression interim representation of the parsed expression
type parsedExpression[T any] struct {
	sym    string
	params []*parsedExpression[T]
}

// parseFunctions parses many function definitions
func ParseFunctions(s string) ([]*FunParsed, error) {
	lines, err := splitLinesStripComments(s)
	if err != nil {
		return nil, err
	}
	ret, err := parseDefs(lines)
	if err != nil {
		return nil, err
	}
	return ret, nil
}

func splitLinesStripComments(s string) ([]string, error) {
	if len(s) > MaxSourceSize {
		return nil, fmt.Errorf("source is too long. Maximum size is %d, got %d", MaxSourceSize, len(s))
	}
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "//")
		lines = append(lines, strings.TrimSpace(line))
	}
	return lines, nil
}

func parseDefs(lines []string) ([]*FunParsed, error) {
	ret := make([]*FunParsed, 0)
	var current *FunParsed
	for lineno, line := range lines {
		isVararg := false
		var sym, body string
		var found bool

		if strings.HasPrefix(line, "func_vararg ") {
			isVararg = true
			sym, body, found = strings.Cut(strings.TrimPrefix(line, "func_vararg "), ":")
		} else if strings.HasPrefix(line, "func ") {
			sym, body, found = strings.Cut(strings.TrimPrefix(line, "func "), ":")
		}

		if strings.HasPrefix(line, "func_vararg ") || strings.HasPrefix(line, "func ") {
			if current != nil {
				current.SourceCode = stripSpaces(current.SourceCode)
				ret = append(ret, current)
			}
			if !found {
				return nil, fmt.Errorf("':' expectected @ line %d", lineno)
			}
			current = &FunParsed{
				Sym:        strings.TrimSpace(sym),
				SourceCode: body,
				IsVararg:   isVararg,
			}
			if !token.IsIdentifier(current.Sym) {
				return nil, fmt.Errorf("'%s' is not an identifier", sym)
			}
		} else {
			if len(stripSpaces(line)) == 0 {
				continue
			}
			if current == nil {
				return nil, fmt.Errorf("unexpectected symbols @ line %d", lineno)
			}
			current.SourceCode += line
		}
	}
	if current != nil {
		current.SourceCode = stripSpaces(current.SourceCode)
		ret = append(ret, current)
	}
	return ret, nil
}

func stripSpaces(str string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			// if the character is a space, drop it
			return -1
		}
		// else keep it in the string
		return r
	}, str)
}

// preprocessSource strips comments and whitespace from EasyFL source code,
// producing the cleaned string suitable for ExpressionSourceToBytecode.
func preprocessSource(source string) (string, error) {
	lines, err := splitLinesStripComments(source)
	if err != nil {
		return "", err
	}
	return stripSpaces(strings.Join(lines, "")), nil
}

// countParametersFromSource pre-scans the preprocessed source to determine the number
// of parameters by finding the maximum $N reference. Returns 0 if no parameters found.
// This is used to set requiredNumParams before compilation so that #funcName references
// in earlier sources can resolve the correct arity for functions defined in later sources.
func CountParametersFromSource(source string) (int, error) {
	src, err := preprocessSource(source)
	if err != nil {
		return 0, err
	}
	maxParam := -1
	for i := 0; i < len(src); i++ {
		if src[i] == '$' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9' {
			j := i + 1
			for j < len(src) && src[j] >= '0' && src[j] <= '9' {
				j++
			}
			n, err := strconv.Atoi(src[i+1 : j])
			if err != nil {
				continue
			}
			if n > maxParam {
				maxParam = n
			}
		}
	}
	if maxParam < 0 {
		return 0, nil
	}
	return maxParam + 1, nil
}

func parseExpression[T any](s string) (*parsedExpression[T], error) {
	name, rest, foundOpen := strings.Cut(s, "(")
	f := &parsedExpression[T]{
		sym:    name,
		params: make([]*parsedExpression[T], 0),
	}
	if !foundOpen {
		if strings.Contains(rest, ")") || strings.Contains(rest, ",") {
			return nil, fmt.Errorf("unexpected ')': '%s'", s)
		}
		return f, nil
	}
	spl, err := splitArgs(rest)
	if err != nil {
		return nil, err
	}
	var ff *parsedExpression[T]
	for _, _call := range spl {
		if ff, err = parseExpression[T](_call); err != nil {
			return nil, err
		}
		f.params = append(f.params, ff)
	}
	if len(f.params) > MaxParameters {
		return nil, fmt.Errorf("can't be more than %d parameters", MaxParameters)
	}
	return f, nil
}

// parseArgs expects ','-delimited list of calls, which ends with ')'
func splitArgs(argsStr string) ([]string, error) {
	ret := make([]string, 0)
	var buf bytes.Buffer
	level := 0
	for _, c := range []byte(argsStr) {
		if level < 0 {
			return nil, fmt.Errorf("unbalanced paranthesis: '%s'", argsStr)
		}
		switch c {
		case ',':
			if level == 0 {
				p := make([]byte, len(buf.Bytes()))
				copy(p, buf.Bytes())
				ret = append(ret, string(p))
				buf.Reset()
			} else {
				buf.WriteByte(c)
			}
		case '(':
			buf.WriteByte(c)
			level++
		case ')':
			level--
			if level >= 0 {
				buf.WriteByte(c)
			}
		default:
			buf.WriteByte(c)
		}
	}
	if level != -1 {
		return nil, fmt.Errorf("unclosed '(': '%s'", argsStr)
	}
	if len(buf.Bytes()) > 0 {
		p := make([]byte, len(buf.Bytes()))
		copy(p, buf.Bytes())
		ret = append(ret, string(p))
	}
	return ret, nil
}

// Byte serialization of the formula:
//
// prefix[0] || prefix[1] || suffix
// prefix[0] bits
// - bit 7 (FirstByteDataMask) : 0 is library function, 1 is inline data
// - if inline data: bits 6-0 is size of the inline data, 0-127
// - if library function:
//  - if bit 6 (FirstByteLongCallMask) is 0, it is inline parameter only byte prefix[0] is used
//  - bits 5-0 are interpreted inline (values 0-63) call to short embedded function with fixed arity
//    some values are used, some are reserved
//  - if bit 6 (FirstByteLongCallMask) is 1, it is long call.
//  -- bits 5-2 are interpreted as arity of the long call (values 0-15)
//  -- the prefix[0] byte is extended with prefix[1] the prefix 1-2 is interpreted as uint16 bigendian
//  -- bits 9-0 of uint16 is the long code of the called function (values 0-1023)

const (
	FirstByteDataMask          = byte(0b10000000) // byte(0x01) << 7
	FirstByteShortDataLenMask  = ^FirstByteDataMask
	FirstByteLongCallMask      = byte(0b01000000) // byte(0x01) << 6
	FirstByteLongCallArityMask = byte(0b00111100) // byte(0x0f) << 2
	Uint16LongCallCodeMask     = ^(uint16(FirstByteDataMask|FirstByteLongCallMask|FirstByteLongCallArityMask) << 8)
)

// bytecodeFromParsedExpression takes parsed expression and generates bytecode of it
func (f *parsedExpression[T]) bytecodeFromParsedExpression(lib *Library[T], w io.Writer, localScript ...*LocalScript[T]) (int, error) {
	numArgs := 0
	if len(f.params) == 0 {
		isLiteral, nArgs, err := parseLiteral(lib, f.sym, w)
		if err != nil {
			return 0, err
		}
		if isLiteral {
			return nArgs, nil
		}
	}
	// either has arguments or not literal
	// try if it is a short call
	fi, err := lib.FunctionByName(f.sym, localScript...)
	if err != nil {
		return 0, err
	}
	if fi.NumParams >= 0 && fi.NumParams != len(f.params) {
		return 0, fmt.Errorf("%d arguments required, got %d: '%s'", fi.NumParams, len(f.params), f.sym)
	}

	callBytes, err := fi.callPrefix(byte(len(f.params)))
	if err != nil {
		return 0, err
	}
	// write call bytes
	if _, err = w.Write(callBytes); err != nil {
		return 0, err
	}
	// generate code for call parameters
	var n int
	for _, ff := range f.params {
		if n, err = ff.bytecodeFromParsedExpression(lib, w, localScript...); err != nil {
			return 0, err
		}
		if n > numArgs {
			numArgs = n
		}
	}
	return numArgs, nil
}

// if data len < 127, data prefix is one byte FirstByteDataMask | byte(len(data))
// if data len >= 127, data prefix is 3 bytes where first byte is 0xff and next two bytes is big-endian uint16 of the data size

func writeDataWithPrefix(w io.Writer, data []byte) (err error) {
	if len(data) < 127 {
		if _, err = w.Write([]byte{FirstByteDataMask | byte(len(data))}); err != nil {
			return err
		}
	} else {
		// len >= 127
		if len(data) > math.MaxUint16 {
			return fmt.Errorf("too many bytes: %d", len(data))
		}
		if _, err = w.Write([]byte{0xff}); err != nil {
			return err
		}
		if err = binary.Write(w, binary.BigEndian, uint16(len(data))); err != nil {
			return err
		}
	}
	_, err = w.Write(data)
	return
}

func mustDataWithPrefix(data []byte) []byte {
	var buf bytes.Buffer
	err := writeDataWithPrefix(&buf, data)
	easyfl_util.AssertNoError(err)
	return buf.Bytes()
}

func parseLiteral[T any](lib *Library[T], sym string, w io.Writer) (bool, int, error) {
	// write bytecode data
	n, err := strconv.Atoi(sym)
	itIsANumber := err == nil

	var b, funCallPrefix []byte
	var un uint64
	var fi *funInfo

	switch {
	case itIsANumber:
		if n < 0 || n >= 256 {
			return false, 0, fmt.Errorf("integer constant value must be uint8: %s", sym)
		}
		// it is a 1 byte value
		if err = writeDataWithPrefix(w, []byte{byte(n)}); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "$") && sym != "$$":
		// eval parameter reference function
		n, err = strconv.Atoi(sym[1:])
		if err != nil {
			return false, 0, err
		}
		if n < 0 || n > MaxParameters-1 {
			return false, 0, fmt.Errorf("wrong eval parameter reference '%s'", sym)
		}
		if _, err = w.Write([]byte{byte(n)}); err != nil {
			return false, 0, err
		}
		return true, n + 1, nil
	case sym == "nil":
		if _, err = w.Write([]byte{FirstByteDataMask}); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "0x"):
		// it is hexadecimal constant
		if b, err = hex.DecodeString(sym[2:]); err != nil {
			return false, 0, fmt.Errorf("%v: '%s'", err, sym)
		}
		if err = writeDataWithPrefix(w, b); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "x/"):
		// it is an inline bytecode
		if b, err = hex.DecodeString(sym[2:]); err != nil {
			return false, 0, fmt.Errorf("%v: '%s'", err, sym)
		}
		// write the code as is
		if _, err = w.Write(b); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "u16/"):
		// it is u16 constant big endian
		n, err = strconv.Atoi(strings.TrimPrefix(sym, "u16/"))
		if err != nil {
			return false, 0, fmt.Errorf("%v: '%s'", err, sym)
		}
		if n < 0 || n > math.MaxUint16 {
			return false, 0, fmt.Errorf("wrong u16 constant: '%s'", sym)
		}
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(n))
		if err = writeDataWithPrefix(w, b[:]); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "u32/"):
		// it is u32 constant big endian
		n, err = strconv.Atoi(strings.TrimPrefix(sym, "u32/"))
		if err != nil {
			return false, 0, fmt.Errorf("%v: '%s'", err, sym)
		}
		if n < 0 || uint64(n) > math.MaxUint32 {
			return false, 0, fmt.Errorf("wrong u32 constant: '%s'", sym)
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n))
		if err = writeDataWithPrefix(w, b[:]); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "u64/"):
		// it is u64 constant big endian
		if un, err = strconv.ParseUint(strings.TrimPrefix(sym, "u64/"), 10, 64); err != nil {
			return false, 0, fmt.Errorf("%v: '%s'", err, sym)
		}
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], un)
		if err = writeDataWithPrefix(w, b[:]); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "z8/"):
		// it is z8 constant big endian
		n, err = strconv.Atoi(strings.TrimPrefix(sym, "z8/"))
		if err != nil {
			return false, 0, fmt.Errorf("%v: '%s'", err, sym)
		}
		if n < 0 || n > 255 {
			return false, 0, fmt.Errorf("wrong z1 constant: '%s'", sym)
		}
		var d []byte
		if n > 0 {
			d = []byte{byte(n)}
		}
		if err = writeDataWithPrefix(w, d); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "z16/"):
		// it is z16 constant big endian
		n, err = strconv.Atoi(strings.TrimPrefix(sym, "z16/"))
		if err != nil {
			return false, 0, fmt.Errorf("%v: '%s'", err, sym)
		}
		if n < 0 || n > math.MaxUint16 {
			return false, 0, fmt.Errorf("wrong z16 constant: '%s'", sym)
		}
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(n))
		if err = writeDataWithPrefix(w, easyfl_util.TrimLeadingZeroBytes(b[:])); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "z32/"):
		// it is z32 constant big endian
		n, err = strconv.Atoi(strings.TrimPrefix(sym, "z32/"))
		if err != nil {
			return false, 0, fmt.Errorf("%v: '%s'", err, sym)
		}
		if n < 0 || uint64(n) > math.MaxUint32 {
			return false, 0, fmt.Errorf("wrong z32 constant: '%s'", sym)
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n))
		if err = writeDataWithPrefix(w, easyfl_util.TrimLeadingZeroBytes(b[:])); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "z64/"):
		// it is z64 constant big endian
		if un, err = strconv.ParseUint(strings.TrimPrefix(sym, "z64/"), 10, 64); err != nil {
			return false, 0, fmt.Errorf("%v: '%s'", err, sym)
		}
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], un)
		if err = writeDataWithPrefix(w, easyfl_util.TrimLeadingZeroBytes(b[:])); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "#"):
		// function call prefix literal. Value for the functions calls is prefix with arity set to 0
		funName := strings.TrimPrefix(sym, "#")
		if fi, err = lib.FunctionByName(funName); err != nil {
			return false, 0, err
		}
		numArgs := fi.NumParams
		if numArgs < 0 {
			numArgs = 0
		}
		if funCallPrefix, err = fi.callPrefix(byte(numArgs)); err != nil {
			return false, 0, err
		}
		if _, err = w.Write([]byte{FirstByteDataMask | byte(len(funCallPrefix))}); err != nil {
			return false, 0, err
		}
		if _, err = w.Write(funCallPrefix); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	case strings.HasPrefix(sym, "!!!"):
		// 'fail' literal
		msg := strings.TrimPrefix(sym, "!!!")
		msgData := []byte(strings.Replace(msg, "_", " ", -1))
		if len(msgData) > 127 {
			return false, 0, fmt.Errorf("fail message can't be longer than 127 bytes: '%s'", sym)
		}
		fi, err = lib.FunctionByName("fail")
		easyfl_util.AssertNoError(err)
		funCallPrefix, err = fi.callPrefix(1)
		easyfl_util.AssertNoError(err)
		if _, err = w.Write(funCallPrefix); err != nil {
			return false, 0, err
		}
		if _, err = w.Write([]byte{FirstByteDataMask | byte(len(msgData))}); err != nil {
			return false, 0, err
		}
		if _, err = w.Write(msgData); err != nil {
			return false, 0, err
		}
		return true, 0, nil
	}
	return false, 0, nil
}

func (lib *Library[T]) matchesPrefixes(prefix1, prefix2 []byte) (ret bool, err error) {
	if ret = bytes.Equal(prefix1, prefix2); ret {
		return
	}
	var n1, n2 string
	if n1, err = lib.FunctionNameByCallPrefix(prefix1); err != nil {
		return
	}
	if n2, err = lib.FunctionNameByCallPrefix(prefix2); err != nil {
		return
	}
	return n1 == n2, nil
}

// ExpressionSourceToBytecode compiles expression from source form into the canonical bytecode representation
func (lib *Library[T]) ExpressionSourceToBytecode(formulaSource string, localScript ...*LocalScript[T]) ([]byte, int, error) {
	f, err := parseExpression[T](formulaSource)
	if err != nil {
		return nil, 0, err
	}

	var buf bytes.Buffer
	numArgs, err := f.bytecodeFromParsedExpression(lib, &buf, localScript...)
	if err != nil {
		return nil, 0, err
	}
	return buf.Bytes(), numArgs, nil
}

// ExpressionFromBytecode creates an evaluation form of the expression from its canonical representation as a bytecode
func (lib *Library[T]) ExpressionFromBytecode(code []byte, localScript ...*LocalScript[T]) (*Expression[T], error) {
	ret, remaining, _, err := lib.expressionFromBytecode(code, localScript...)
	if err != nil {
		return nil, err
	}
	if len(remaining) != 0 {
		return nil, fmt.Errorf("ExpressionFromBytecode: not all bytes have been consumed in %s. Remaining: %s",
			easyfl_util.Fmt(code), easyfl_util.Fmt(remaining))
	}
	return ret, nil
}

// ExpressionToBytecode converts the evaluation form of the expression into the canonical bytecode form
func ExpressionToBytecode[T any](f *Expression[T]) []byte {
	var buf bytes.Buffer
	easyfl_util.AssertNoError(writeExpressionBytecode(&buf, f))
	return buf.Bytes()
}

// ExpressionToSource converts evaluation form of the expression into the source form (decompiles).
// Functions appear by their permanent names: aliases are known to the library, see DecompileBytecode.
func ExpressionToSource[T any](f *Expression[T]) string {
	var buf bytes.Buffer
	easyfl_util.AssertNoError(writeExpressionSource(&buf, f, func(sym string) string { return sym }))
	return string(buf.Bytes())
}

func writeExpressionBytecode[T any](w io.Writer, expr *Expression[T]) error {
	if _, err := w.Write(expr.CallPrefix); err != nil {
		return err
	}
	for _, arg := range expr.Args {
		if err := writeExpressionBytecode(w, arg); err != nil {
			return err
		}
	}
	return nil
}

func writeExpressionSource[T any](w io.Writer, f *Expression[T], displayName func(sym string) string) error {
	if _, err := w.Write([]byte(displayName(f.FunctionName))); err != nil {
		return err
	}
	if len(f.Args) > 0 {
		if _, err := w.Write([]byte{'('}); err != nil {
			return err
		}
	}
	first := true
	for _, arg := range f.Args {
		if !first {
			if _, err := w.Write([]byte{','}); err != nil {
				return err
			}
		}
		if err := writeExpressionSource(w, arg, displayName); err != nil {
			return err
		}
		first = false
	}
	if len(f.Args) > 0 {
		if _, err := w.Write([]byte{')'}); err != nil {
			return err
		}
	}
	return nil
}

// expressionFromBytecode parses bytecode into the executable expression tree
func (lib *Library[T]) expressionFromBytecode(bytecode []byte, localScript ...*LocalScript[T]) (*Expression[T], []byte, byte, error) {
	if len(bytecode) == 0 {
		return nil, nil, 0xff, io.ErrUnexpectedEOF
	}

	dataWithPrefix, itIsData, dataSize, err := parseBytecodeInlineData(bytecode)
	if err != nil {
		return nil, nil, 0xff, err
	}
	prefixSize := 1
	if dataSize >= 127 {
		prefixSize = 3
	}
	// The long form under 127 bytes was decoded with a 1-byte prefix, so its
	// length bytes became part of the value, while InlineData and the
	// decompiler read it differently.
	if itIsData && lib.rules.Strict && bytecode[0] == 0xff && dataSize < 127 {
		return nil, nil, 0xff, fmt.Errorf("non-canonical inline data: long form for %d bytes", dataSize)
	}
	if itIsData {
		var sym string
		data := dataWithPrefix[prefixSize : prefixSize+dataSize]
		if len(data) == 1 {
			sym = fmt.Sprintf("%d", data[0])
		} else {
			sym = fmt.Sprintf("0x%s", hex.EncodeToString(dataWithPrefix[prefixSize:]))
		}
		ret := newExpression[T](sym, dataWithPrefix, 0)
		ret.EvalFunc, err = dataFunction[T](dataWithPrefix[prefixSize:])
		if err != nil {
			return nil, nil, 0, err
		}
		return ret, bytecode[len(dataWithPrefix):], 0xff, nil
	}
	maxParameterNumber := byte(0xff)

	// function call expected
	callPrefix, evalFun, arity, sym, err := lib.ParseCallPrefix(bytecode, localScript...)
	if err != nil {
		return nil, nil, 0xff, err
	}
	if len(callPrefix) == 1 && callPrefix[0] < LastEmbeddedReserved {
		// it is a parameter function call
		maxParameterNumber = callPrefix[0] // & (^BytecodeParameterFlag)
	}
	if len(callPrefix) == 1 && arity < 0 {
		return nil, nil, 0xff, fmt.Errorf("EasyFL: short embedded with vararg is not allowed")
	}
	easyfl_util.Assertf(arity >= 0, "EasyFL: arity >= 0")

	ret := newExpression[T](sym, callPrefix, arity)

	bytecode = bytecode[len(callPrefix):]
	// collect call Args
	var p *Expression[T]
	var m byte
	for i := 0; i < arity; i++ {
		p, bytecode, m, err = lib.expressionFromBytecode(bytecode, localScript...)
		if err != nil {
			return nil, nil, 0xff, err
		}
		if m != 0xff {
			if maxParameterNumber == 0xff || m > maxParameterNumber {
				maxParameterNumber = m
			}
		}
		ret.Args[i] = p
	}
	ret.EvalFunc = evalFun
	return ret, bytecode, maxParameterNumber, nil
}

// CompileExpression compiles from sources directly into the evaluation form
func (lib *Library[T]) CompileExpression(source string, localScript ...*LocalScript[T]) (*Expression[T], int, []byte, error) {
	lines, err := splitLinesStripComments(source)
	if err != nil {
		return nil, 0, nil, err
	}
	src := strings.Join(lines, "")
	bytecode, numParams, err := lib.ExpressionSourceToBytecode(stripSpaces(src), localScript...)
	if err != nil {
		return nil, 0, nil, err
	}
	ret, err := lib.ExpressionFromBytecode(bytecode, localScript...)
	if err != nil {
		return nil, 0, nil, err
	}
	return ret, numParams, bytecode, nil
}

// DecompileBytecode decompiles canonical bytecode into source. Symbols are
// restored wherever possible. If a *LocalScript[T] is passed, local-call
// prefixes resolve to that script's symbols. A function with aliases is shown
// by the last of them; use ParseBytecodeOneLevel to recognise a function.
func (lib *Library[T]) DecompileBytecode(code []byte, localScript ...*LocalScript[T]) (string, error) {
	f, err := lib.ExpressionFromBytecode(code, localScript...)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err = writeExpressionSource(&buf, f, lib.displayName); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func dataFunction[T any](data []byte) (ret EvalFunction[T], err error) {
	if len(data) > MaxDataSize {
		err = fmt.Errorf("EasyFL: data too large. Max is %d, got %d", MaxDataSize, len(data))
		return
	}
	ret = EvalFunction[T]{
		EmbeddedFunction: func(par *CallParams[T]) []byte {
			return data
		},
		bytecode: mustDataWithPrefix(data),
	}
	return
}

// parseCallPrefix analyzes the prefix of the bytecode. The prefix contains information about functions to call and the number of arguments
// The prefix is 1-byte long for short calls and 2-byte long for long calls
// In the bytecode, the prefix is followed by the arguments
// returns:
// - call prefix
// - eval function
// - call arity
// - symbol
// - error or nil
func (lib *Library[T]) ParseCallPrefix(code []byte, localScript ...*LocalScript[T]) ([]byte, EvalFunction[T], int, string, error) {
	if len(code) == 0 || HasInlineDataPrefix(code) {
		return nil, EvalFunction[T]{}, 0, "", fmt.Errorf("parseCallPrefix: not a function call")
	}

	var evalFun EvalFunction[T]
	var embeddedFun EmbeddedFunction[T]
	var numParams, arity int
	var err error
	var callPrefix []byte
	var sym string

	if code[0]&FirstByteLongCallMask == 0 {
		// short call
		if code[0] <= LastEmbeddedReserved {
			// this is a param reference
			// eval param reference
			evalFun = EvalFunction[T]{
				EmbeddedFunction: evalEvalParamFun[T](code[0]),
			}
			sym = fmt.Sprintf("$%d", code[0])
		} else {
			embeddedFun, arity, sym, err = lib.functionByCode(uint16(code[0]))
			if err != nil {
				return nil, EvalFunction[T]{}, 0, sym, err
			}
			evalFun = EvalFunction[T]{
				EmbeddedFunction: embeddedFun,
				bytecode:         code,
			}
		}
		callPrefix = code[:1]
	} else {
		// long call
		if len(code) < 2 {
			return nil, EvalFunction[T]{}, 0, "", io.ErrUnexpectedEOF
		}
		arity = int((code[0] & FirstByteLongCallArityMask) >> 2)
		t := binary.BigEndian.Uint16(code[:2])
		idx := t & Uint16LongCallCodeMask
		if idx > FirstLocalFunCode {
			return nil, EvalFunction[T]{}, 0, "", fmt.Errorf("wrong call prefix")
		}
		callPrefix = code[:2]
		if idx == FirstLocalFunCode {
			// it is a local library call
			if len(localScript) == 0 {
				return nil, EvalFunction[T]{}, 0, "", fmt.Errorf("local library not provided")
			}
			if len(code) < 3 {
				return nil, EvalFunction[T]{}, 0, "", io.ErrUnexpectedEOF
			}
			idx = uint16(FirstLocalFunCode) + uint16(code[2])
			callPrefix = code[:3]
		}
		embeddedFun, numParams, sym, err = lib.functionByCode(idx, localScript...)
		if err != nil {
			return nil, EvalFunction[T]{}, 0, "", err
		}
		if numParams > 0 && numParams != arity {
			return nil, EvalFunction[T]{}, 0, "", fmt.Errorf("wrong number of call args")
		}
		evalFun = EvalFunction[T]{
			EmbeddedFunction: embeddedFun,
			bytecode:         code,
		}
	}
	return callPrefix, evalFun, arity, sym, nil
}

func (lib *Library[T]) ParseNumArgs(code []byte) (arity int, err error) {
	if HasInlineDataPrefix(code) {
		return 0, nil
	}
	if len(code) == 0 {
		return 0, fmt.Errorf("parseCallPrefix: not a function call")
	}

	if code[0]&FirstByteLongCallMask == 0 {
		// short call
		_, arity, _, err = lib.functionByCode(uint16(code[0]))
		return
	}
	// long call
	if len(code) < 2 {
		return 0, io.ErrUnexpectedEOF
	}
	arity = int((code[0] & FirstByteLongCallArityMask) >> 2)
	return
}

// parseBytecodeInlineData attempts to parse beginning of the code as inline data
// Function used is binary code analysis
// Returns:
// - parsed data including the 1 or 3-byte prefix, if it is data, otherwise nil
// - true if it is data, false if not (it is a function call)
// - size of the data:
// - EOF if not enough data
func parseBytecodeInlineData(code []byte) ([]byte, bool, int, error) {
	if !HasInlineDataPrefix(code) {
		// not data
		return nil, false, 0, nil
	}
	// it is data
	var size int
	if code[0] != 0xff {
		// short data
		size = int(code[0] & FirstByteShortDataLenMask)
		if len(code) < size+1 {
			// too short
			return nil, false, 0, io.ErrUnexpectedEOF
		}
		return code[0 : 1+size], true, size, nil
	}
	// long data
	if len(code) < 3 {
		// too short
		return nil, false, 0, io.ErrUnexpectedEOF
	}
	size = int(binary.BigEndian.Uint16(code[1:3]))
	if len(code) < size+3 {
		// too short
		return nil, false, 0, io.ErrUnexpectedEOF
	}
	return code[0 : 3+size], true, size, nil
}

func HasInlineDataPrefix(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	return data[0]&FirstByteDataMask != 0
}

// StripDataPrefix if the first byte is a data prefix, strips it. Usually used for the data prefix returned by parseBytecodeInlineData
func StripDataPrefix(data []byte) []byte {
	_, isInlineData, dataSize, err := parseBytecodeInlineData(data)
	if !isInlineData || err != nil {
		return nil
	}
	prefixSize := 1
	if dataSize >= 127 {
		prefixSize = 3
	}
	return data[prefixSize:]
}

func InlineDataBytecode(data []byte) []byte {
	var buf bytes.Buffer
	err := writeDataWithPrefix(&buf, data)
	easyfl_util.AssertNoError(err)
	return buf.Bytes()
}

// ParsePrefixBytecode tries to parse first 1, 2 or 3 bytes as a prefix, which contains
// all information about the function call
// Returns:
// 1 byte for the short calls and inline data
// 2 bytes for the long calls
// 3 bytes for local library call
func (lib *Library[T]) ParsePrefixBytecode(code []byte) ([]byte, error) {
	callPrefix, _, _, _, err := lib.ParseCallPrefix(code)
	if err != nil {
		return nil, err
	}
	return callPrefix, nil
}

// ParseBytecodeOneLevel parses bytecode of the function. The symbol returned is
// always the permanent name, never an alias. Returns:
// - if it is inline data, it returns its prefix
// - if it is a function call, it returns pref, arg1, ... argN, where
// -- perf is a call prefix
// -- argi is a canonical bytecode of the argument i
// Note, that argi is a canonical form of some expression too and the original expression is a concatenation
// of its on-level parsed form.
// To have the next level, the argument can be parsed one level again
func (lib *Library[T]) ParseBytecodeOneLevel(code []byte, expectedNumArgs ...int) (string, []byte, [][]byte, error) {
	f, err := lib.ExpressionFromBytecode(code)

	if err != nil {
		return "", nil, nil, err
	}
	if len(expectedNumArgs) > 0 && len(f.Args) != expectedNumArgs[0] {
		return "", nil, nil, fmt.Errorf("ParseBytecodeOneLevel (sym = %s): unexpected number of 1st level call arguments: expected %d, got %d",
			f.FunctionName, expectedNumArgs[0], len(f.Args))
	}
	args := make([][]byte, len(f.Args))

	prefix := f.CallPrefix
	for i, arg := range f.Args {
		var buf bytes.Buffer
		if err = writeExpressionBytecode(&buf, arg); err != nil {
			return "", nil, nil, err
		}
		args[i] = buf.Bytes()
	}
	return f.FunctionName, prefix, args, nil
}

// ComposeBytecodeOneLevel creates a source form of the one-level parsed expression. The nested function calls
// take a form of 'x/....' source literals
func ComposeBytecodeOneLevel(sym string, args [][]byte) string {
	ret := sym
	first := true
	if len(args) > 0 {
		ret += "("
	}
	for _, arg := range args {
		if !first {
			ret += ","
		}
		if len(arg) == 0 {
			ret += "nil"
		} else {
			if arg[0]&FirstByteDataMask != 0 {
				// it is data
				if len(arg) == 2 {
					// one byte constant
					ret += fmt.Sprintf("%d", arg[1])
				} else {
					ret += fmt.Sprintf("0x%s", hex.EncodeToString(arg[1:]))
				}
			} else {
				// it is a function call
				ret += fmt.Sprintf("x/%s", hex.EncodeToString(arg))
			}
		}
		first = false
	}
	if len(args) > 0 {
		ret += ")"
	}
	return ret
}

func makeEmbeddedFunForExpression[T any](sym string, expr *Expression[T]) EmbeddedFunction[T] {
	return func(par *CallParams[T]) []byte {
		// Reuse the caller's slicepool. The result lives in that pool and
		// stays valid until the top-level eval disposes it. No per-call
		// New / Dispose / defensive copy.
		varScope := newVarScope[T](len(par.args))
		for i := range varScope {
			varScope[i] = newCall(par.args[i].EvalFunc, par.args[i].Args, par.evalContext)
		}
		defer disposeVarScope(varScope)

		ret := evalExpression(par.glb, par.spool, par.budget, expr, varScope)

		return ret
	}
}
