package dnsd

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// rsaAlgorithms lists the three signature algorithms of an RSA key, and
// whether dnsd accepts them.
var rsaAlgorithms = []struct {
	name     string
	accepted bool
}{
	{ssh.KeyAlgoRSA, false},
	{ssh.KeyAlgoRSASHA256, true},
	{ssh.KeyAlgoRSASHA512, true},
}

func newRSASigner(t *testing.T) ssh.AlgorithmSigner {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("create RSA signer: %v", err)
	}
	return signer.(ssh.AlgorithmSigner)
}

// signWith returns the encoded signature of text, after checking that it
// really uses the algorithm asked for.
func signWith(t *testing.T, signer ssh.AlgorithmSigner, text, algorithm string) string {
	t.Helper()
	sig, err := signer.SignWithAlgorithm(rand.Reader, []byte(text), algorithm)
	if err != nil {
		t.Fatalf("sign with %s: %v", algorithm, err)
	}
	if sig.Format != algorithm {
		t.Fatalf("signature uses %s, want %s", sig.Format, algorithm)
	}
	return base64.StdEncoding.EncodeToString(ssh.Marshal(sig))
}

func writeKeyFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func checkAlgorithmVerdict(t *testing.T, err error, accepted bool) {
	t.Helper()
	if accepted {
		if err != nil {
			t.Errorf("refused: %v", err)
		}
		return
	}
	if err == nil {
		t.Error("accepted, want a refusal")
	} else if !strings.Contains(err.Error(), "uses SHA-1") {
		t.Errorf("error = %q, want it to name SHA-1", err)
	}
}

func TestRSASignatureAlgorithms(t *testing.T) {
	signer := newRSASigner(t)
	publicKey := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	cfg := GRPCConfig{AuthorizedKeysFile: writeKeyFile(t, "authorized_keys", publicKey)}
	const text = "text to sign"

	for _, algorithm := range rsaAlgorithms {
		signature := signWith(t, signer, text, algorithm.name)
		t.Run("update/"+algorithm.name, func(t *testing.T) {
			err := verifyDynamicRequest(DynamicSubmitRequest{
				PayloadHCL: text,
				PublicKey:  publicKey,
				Signature:  signature,
			}, cfg)
			checkAlgorithmVerdict(t, err, algorithm.accepted)
		})
		t.Run("token/"+algorithm.name, func(t *testing.T) {
			err := verifySignedString(text, publicKey, signature, cfg)
			checkAlgorithmVerdict(t, err, algorithm.accepted)
		})
	}
}

func TestCertificateAuthorityAlgorithms(t *testing.T) {
	_, userKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate user key: %v", err)
	}
	user, err := ssh.NewSignerFromKey(userKey)
	if err != nil {
		t.Fatalf("create user signer: %v", err)
	}
	authority := newRSASigner(t)

	const email = "alice@example.com"
	const text = "text to sign"
	cfg := GRPCConfig{
		TrustedUserCAKeysFile: writeKeyFile(t, "trusted_user_ca_keys", string(ssh.MarshalAuthorizedKey(authority.PublicKey()))),
		AuthorizedEmailsFile:  writeKeyFile(t, "authorized_emails", email+"\n"),
	}
	signature := signWith(t, user.(ssh.AlgorithmSigner), text, ssh.KeyAlgoED25519)

	for _, algorithm := range rsaAlgorithms {
		t.Run(algorithm.name, func(t *testing.T) {
			signer, err := ssh.NewSignerWithAlgorithms(authority, []string{algorithm.name})
			if err != nil {
				t.Fatalf("restrict the authority to %s: %v", algorithm.name, err)
			}
			cert := &ssh.Certificate{
				Key:             user.PublicKey(),
				CertType:        ssh.UserCert,
				KeyId:           email,
				ValidPrincipals: []string{email},
				ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
				ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
			}
			if err := cert.SignCert(rand.Reader, signer); err != nil {
				t.Fatalf("sign certificate: %v", err)
			}
			if cert.Signature.Format != algorithm.name {
				t.Fatalf("certificate signed with %s, want %s", cert.Signature.Format, algorithm.name)
			}

			err = verifySignedString(text, string(ssh.MarshalAuthorizedKey(cert)), signature, cfg)
			checkAlgorithmVerdict(t, err, algorithm.accepted)
		})
	}
}
