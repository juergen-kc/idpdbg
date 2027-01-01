package ndr

import (
	"bytes"
	"reflect"
	"testing"
)

var bytesT = reflect.TypeOf([]byte(nil))

// Counts are refused when one, a product of dimensions, or the running
// total of elements exceeds the input; the first refusal sticks.
func TestCountOK(t *testing.T) {
	dec := NewDecoder(bytes.NewReader(make([]byte, 100)))
	if err := dec.countOK(bytesT, 60); err != nil {
		t.Fatalf("60 of 100: %v", err)
	}
	if err := dec.countOK(bytesT, 60); err == nil {
		t.Error("a running total of 120 elements from 100 bytes was allowed")
	}
	if dec.Refused() == nil || dec.countOK(bytesT, 1) == nil {
		t.Error("the refusal did not stick")
	}
	dec = NewDecoder(bytes.NewReader(make([]byte, 100)))
	if err := dec.countOK(reflect.TypeOf([][]byte(nil)), 20, 20); err == nil {
		t.Error("a 20x20 array from 100 bytes was allowed")
	}
	dec = NewDecoder(bytes.NewReader(make([]byte, 100)))
	if err := dec.countOK(bytesT, 101); err == nil {
		t.Error("a count above the input was allowed")
	}
}

// Counts are also bounded by the Go bytes their elements take: 16 per byte
// of input plus 64 KiB, so a count within the input of large elements
// (eighth review) is refused.
func TestCountOKBytes(t *testing.T) {
	type big struct{ B [256]byte }
	n := 8 << 10
	dec := NewDecoder(bytes.NewReader(make([]byte, n)))
	if err := dec.countOK(bytesT, n); err != nil {
		t.Fatalf("%d one-byte elements from %d bytes: %v", n, n, err)
	}
	dec = NewDecoder(bytes.NewReader(make([]byte, n)))
	if err := dec.countOK(reflect.TypeOf([]big(nil)), n); err == nil {
		t.Errorf("%d elements of 256 bytes (%d MiB) from %d bytes were allowed", n, n*256>>20, n)
	}
}

// The copy decodes exactly as upstream does, wrapped 32-bit sums included,
// so a count after a wrapped string is still checked: max 0, offset
// 0xFFFFFFFF and count 1 (upstream continues), then an array of max
// 0xFFFFFFFF. And a wrapped count that upstream would allocate is refused.
func TestWrappedCountsStillChecked(t *testing.T) {
	type S struct {
		Str []uint16 `ndr:"conformant,varying"`
	}
	type T struct {
		A []uint16 `ndr:"conformant,varying"`
		B []uint32 `ndr:"conformant"`
	}
	hdr := []byte{1, 0x10, 8, 0, 0xcc, 0xcc, 0xcc, 0xcc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0}
	u32 := func(v ...uint32) []byte {
		var b []byte
		for _, x := range v {
			b = append(b, byte(x), byte(x>>8), byte(x>>16), byte(x>>24))
		}
		return b
	}
	// Conformant maxima of T are hoisted: A's max 0, B's max 0xFFFFFFFF;
	// then A's offset 0xFFFFFFFF and count 1, then B's elements.
	b := append(append([]byte{}, hdr...), u32(0, 0xFFFFFFFF, 0xFFFFFFFF, 1, 7, 7, 7, 7)...)
	dec := NewDecoder(bytes.NewReader(b))
	dec.Decode(&T{})
	if dec.Refused() == nil {
		t.Error("an array of 2^32-1 elements after a wrapped string was not refused")
	}
	b = append(append([]byte{}, hdr...), u32(0, 0x80000000, 0x80000000)...)
	dec = NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&S{}); err == nil || dec.Refused() == nil {
		t.Errorf("wrapped offset+count of 2^31: err=%v refused=%v", err, dec.Refused())
	}
}
