package tuples

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"
)

// A three-level tree, root -> (a, (b0, b1, (c0, c1))), read by AtPath at every depth: each index
// selects one element of the tuple at that depth, and an empty path returns the bytes unchanged.
func TestAtPath(t *testing.T) {
	inner := MakeTupleFromDataElements([]byte("c0"), []byte("c1")).Bytes()
	mid := MakeTupleFromDataElements([]byte("b0"), []byte("b1"), inner).Bytes()
	root := MakeTupleFromDataElements([]byte("a"), mid).Bytes()

	got, err := AtPath(root, 16)
	require.NoError(t, err)
	require.Equal(t, root, got)

	got, err = AtPath(root, 16, 0)
	require.NoError(t, err)
	require.Equal(t, []byte("a"), got)

	got, err = AtPath(root, 16, 1, 1)
	require.NoError(t, err)
	require.Equal(t, []byte("b1"), got)

	got, err = AtPath(root, 16, 1, 2, 0)
	require.NoError(t, err)
	require.Equal(t, []byte("c0"), got)
}

// AtPath refuses what it cannot read: an index past the end, a path deeper than the tree (a leaf is
// not a tuple), a tuple with more elements than allowed, and bytes that are not a tuple.
func TestAtPathErrors(t *testing.T) {
	root := MakeTupleFromDataElements([]byte("a"), MakeTupleFromDataElements([]byte("b0"), []byte("b1")).Bytes()).Bytes()

	_, err := AtPath(root, 16, 2)
	require.Error(t, err)
	_, err = AtPath(root, 16, 1, 5)
	require.Error(t, err)
	_, err = AtPath(root, 16, 0, 0) // "a" is no tuple
	require.Error(t, err)
	_, err = AtPath(root, 1, 0) // the root has two elements
	require.Error(t, err)
	_, err = AtPath([]byte{0xff}, 16, 0)
	require.Error(t, err)
}

// MerkleRoot is blake2b of the concatenated element hashes, at the requested size, and a proof of
// one element (the element and the other hashes) rebuilds the same root.
func TestMerkleRoot(t *testing.T) {
	elems := [][]byte{[]byte("d"), []byte("v1"), {}, bytes.Repeat([]byte{7}, 300)}

	h32 := func(b []byte) []byte { s := blake2b.Sum256(b); return s[:] }
	var cat []byte
	for _, e := range elems {
		cat = append(cat, h32(e)...)
	}
	require.Equal(t, h32(cat), MerkleRoot(32, elems...))

	root := MerkleRoot(24, elems...)
	require.Len(t, root, 24)
	// proof of element 1: its bytes and the hashes of the others, in order
	proof := slicesConcat(Hash(24, elems[0]), Hash(24, elems[1]), Hash(24, elems[2]), Hash(24, elems[3]))
	require.Equal(t, root, Hash(24, proof))
	require.NotEqual(t, root, MerkleRoot(24, elems[0], []byte("v2"), elems[2], elems[3]))
	require.NotEqual(t, root, MerkleRoot(24, elems[1], elems[0], elems[2], elems[3]), "order matters")
}

func slicesConcat(b ...[]byte) (ret []byte) {
	for _, x := range b {
		ret = append(ret, x...)
	}
	return
}

// Hash rejects a size blake2b does not support.
func TestHashSize(t *testing.T) {
	require.Len(t, Hash(1, nil), 1)
	require.Len(t, Hash(64, nil), 64)
	require.Panics(t, func() { Hash(0, nil) })
	require.Panics(t, func() { Hash(65, nil) })
}
