package link

import (
	"crypto/sha256"
	"encoding/hex"
)

// PayloadDigest gives the independent probe and sender a comparable identity
// for frames that share a flow, mark, size and sequence number.
func PayloadDigest(payload []byte) string {
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}
