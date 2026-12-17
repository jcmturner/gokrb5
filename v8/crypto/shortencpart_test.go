package crypto

import (
	"crypto/rand"
	"testing"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/assert"
)

// TestDecryptEncPartShortCiphertext covers the initiator side: a client
// decrypts the enc-part of an AP-REP, or of an AS-REP or TGS-REP, with
// DecryptEncPart before anything about the peer has been verified, so a short
// enc-part from the network must be an error and never a panic.
func TestDecryptEncPartShortCiphertext(t *testing.T) {
	t.Parallel()
	for _, id := range []int32{
		etypeID.AES128_CTS_HMAC_SHA1_96,
		etypeID.AES256_CTS_HMAC_SHA1_96,
		etypeID.AES128_CTS_HMAC_SHA256_128,
		etypeID.AES256_CTS_HMAC_SHA384_192,
		etypeID.RC4_HMAC,
	} {
		et, err := GetEtype(id)
		if err != nil {
			t.Fatalf("etype %d: %v", id, err)
		}
		key := make([]byte, et.GetKeyByteSize())
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		k := types.EncryptionKey{KeyType: id, KeyValue: key}

		max := et.GetConfounderByteSize() + et.GetHMACBitLength()/8
		for _, usage := range []uint32{keyusage.AS_REP_ENCPART, keyusage.AP_REP_ENCPART} {
			for n := 0; n <= max; n++ {
				ed := types.EncryptedData{EType: id, Cipher: make([]byte, n)}
				assert.NotPanics(t, func() {
					_, err := DecryptEncPart(ed, k, usage)
					assert.Error(t, err, "etype %d, usage %d, ciphertext of %d bytes", id, usage, n)
				}, "etype %d, usage %d, ciphertext of %d bytes", id, usage, n)
			}
		}
	}
}
