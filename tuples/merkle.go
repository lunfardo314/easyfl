package tuples

import (
	"fmt"

	"golang.org/x/crypto/blake2b"
)

// AtPath reads the element at path from serialized nested tuples, descending one tuple per index.
// Only the tuples on the path are parsed, each with at most maxNumElements elements, so a reader of
// a tree of fixed depth gets one value without decoding the rest. An empty path returns data itself.
func AtPath(data []byte, maxNumElements int, path ...int) ([]byte, error) {
	for depth, idx := range path {
		t, err := TupleFromBytes(data, maxNumElements)
		if err != nil {
			return nil, fmt.Errorf("AtPath: depth %d: %w", depth, err)
		}
		if data, err = t.At(idx); err != nil {
			return nil, fmt.Errorf("AtPath: depth %d: %w", depth, err)
		}
	}
	return data, nil
}

// Hash is blake2b of hashSize bytes, 1 to 64. Another size is a programming error and panics.
func Hash(hashSize int, data []byte) []byte {
	h, err := blake2b.New(hashSize, nil)
	if err != nil {
		panic(fmt.Errorf("tuples.Hash: %w", err))
	}
	h.Write(data)
	return h.Sum(nil)
}

// MerkleRoot is the hash of the concatenated hashes of the elements, H(H(e_0) || ... || H(e_n-1)),
// with H blake2b of hashSize bytes. A proof of one element is that element and the hashes of the
// others: the verifier knows which level it hashes, so no prefix marks leaves from nodes.
func MerkleRoot(hashSize int, elements ...[]byte) []byte {
	hashes := make([]byte, 0, hashSize*len(elements))
	for _, e := range elements {
		hashes = append(hashes, Hash(hashSize, e)...)
	}
	return Hash(hashSize, hashes)
}
