// Copied from github.com/jcmturner/rpc/v2 v2.0.3, package ndr (Apache License
// 2.0, see LICENSE in this directory). Changed by idpdbg: every element count
// read from the stream is checked against the bytes left before it sizes an
// allocation (see countOK in decoder.go).

package ndr

import (
	"fmt"
	"reflect"
)

func (dec *Decoder) fillPipe(v reflect.Value, tag reflect.StructTag) error {
	s, err := dec.readUint32() // read element count of first chunk
	if err != nil {
		return err
	}
	a := reflect.MakeSlice(v.Type(), 0, 0)
	if err := dec.countOK(v.Type(), int(s)); err != nil {
		return err
	}
	c := reflect.MakeSlice(v.Type(), int(s), int(s))
	for s != 0 {
		for i := 0; i < int(s); i++ {
			err := dec.fill(c.Index(i), tag, &[]deferedPtr{})
			if err != nil {
				return fmt.Errorf("could not fill element %d of pipe: %v", i, err)
			}
		}
		s, err = dec.readUint32() // read element count of first chunk
		if err != nil {
			return err
		}
		a = reflect.AppendSlice(a, c)
		if err := dec.countOK(v.Type(), int(s)); err != nil {
			return err
		}
		c = reflect.MakeSlice(v.Type(), int(s), int(s))
	}
	v.Set(a)
	return nil
}
