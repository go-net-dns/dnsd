package dnsd

import (
	"fmt"

	"golang.org/x/crypto/ssh"
)

// checkSignatureAlgorithm refuses an RSA signature made with SHA-1, which the
// ssh package still verifies. The name "ssh-rsa" stands both for the format of
// every RSA key and for that one signature algorithm (RFC 8332, section 3), so
// the same key stays usable with rsa-sha2-256 or rsa-sha2-512.
func checkSignatureAlgorithm(sig *ssh.Signature) error {
	if sig != nil && sig.Format == ssh.KeyAlgoRSA {
		return fmt.Errorf("signature algorithm %s uses SHA-1: sign with %s or %s",
			ssh.KeyAlgoRSA, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512)
	}
	return nil
}
