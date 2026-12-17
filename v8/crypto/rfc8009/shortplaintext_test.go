package rfc8009_test

import (
	"testing"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/crypto/etype"
	"github.com/jcmturner/gokrb5/v8/crypto/rfc8009"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
)

// shortPlaintext is an etype whose decryption yields fewer bytes than a
// confounder while the integrity check passes, the case the second length
// check in DecryptMessage exists for.
type shortPlaintext struct {
	etype.EType
}

func (shortPlaintext) DecryptData(key, data []byte) ([]byte, error) { return []byte{1}, nil }

func (shortPlaintext) VerifyIntegrity(protocolKey, ct, pt []byte, usage uint32) bool { return true }

func TestDecryptMessageShortPlaintext(t *testing.T) {
	for _, id := range []int32{etypeID.AES128_CTS_HMAC_SHA256_128, etypeID.AES256_CTS_HMAC_SHA384_192} {
		e, err := crypto.GetEtype(id)
		if err != nil {
			t.Fatal(err)
		}
		fake := shortPlaintext{e}
		key := make([]byte, e.GetKeyByteSize())
		// Exactly a confounder plus a checksum, so the ciphertext length check passes.
		ct := make([]byte, e.GetConfounderByteSize()+e.GetHMACBitLength()/8)
		var out []byte
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("etype %d: panic: %v", id, r)
				}
			}()
			out, err = rfc8009.DecryptMessage(key, ct, 3, fake)
		}()
		if err == nil {
			t.Errorf("etype %d: expected an error, got plaintext %x", id, out)
		}
	}
}
