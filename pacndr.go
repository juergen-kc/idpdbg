package main

import (
	"bytes"
	"fmt"

	"github.com/jcmturner/gokrb5/v8/pac"
	"github.com/jcmturner/rpc/v2/mstypes"
	"github.com/juergen-kc/idpdbg/internal/ndr"
	"golang.org/x/net/http2/hpack"
)

// pacNDROK decodes every NDR-encoded PAC buffer gokrb5 would decode with a
// copy of its NDR decoder that refuses element counts larger than the bytes
// left (internal/ndr). gokrb5's own decoder sizes arrays from 32-bit counts
// in the stream before reading them, so a buffer of a few bytes that passes
// pacBoundsOK could ask for tens of GiB: an out-of-memory crash no recover
// catches. It runs before the server signature is checked, so the KDC (or
// whoever wrote a PAC passed to krb.pac) need not hold any key.
func pacNDROK(p *pac.PACType) error {
	for i, buf := range p.Buffers {
		if uint64(buf.Offset)+uint64(buf.CBBufferSize) > uint64(len(p.Data)) {
			return fmt.Errorf("PAC buffer %d lies outside the PAC", i)
		}
		b := p.Data[buf.Offset : buf.Offset+uint64(buf.CBBufferSize)]
		var err error
		switch buf.ULType {
		case 1:
			err = ndrDecode(b, new(pac.KerbValidationInfo))
		case 11:
			err = ndrDecode(b, new(pac.S4UDelegationInfo))
		case 14:
			err = ndrDecode(b, new(pac.DeviceInfo))
		case 13, 15:
			err = claimsNDROK(b)
		default:
			continue
		}
		if err != nil {
			return fmt.Errorf("PAC buffer %d (type %d): %w", i, buf.ULType, err)
		}
	}
	return nil
}

func ndrDecode(b []byte, v any) error {
	return ndr.NewDecoder(bytes.NewReader(b)).Decode(v)
}

// claimsNDROK checks a claims buffer as gokrb5 decodes it: the metadata,
// then the claims set it carries, Huffman-decoded when so compressed.
func claimsNDROK(b []byte) error {
	var m mstypes.ClaimsSetMetadata
	if err := ndrDecode(b, &m); err != nil {
		return err
	}
	cs := m.ClaimsSetBytes
	switch m.CompressionFormat {
	case mstypes.CompressionFormatNone:
	case mstypes.CompressionFormatXPressHuff:
		var out bytes.Buffer
		if _, err := hpack.HuffmanDecode(&out, cs); err != nil {
			return nil // gokrb5 stops here too
		}
		cs = out.Bytes()
	default:
		return nil // formats gokrb5 refuses without decoding
	}
	if len(cs) == 0 {
		return nil
	}
	return ndrDecode(cs, new(mstypes.ClaimsSet))
}
