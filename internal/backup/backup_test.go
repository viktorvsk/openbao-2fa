package backup

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if !strings.HasPrefix(kp.PublicKey, PublicKeyPrefix) {
		t.Fatalf("unexpected public key prefix: %q", kp.PublicKey)
	}
	if !strings.HasPrefix(kp.PrivateKey, SecretKeyPrefix) {
		t.Fatalf("unexpected private key prefix: %q", kp.PrivateKey)
	}

	derivedPub, err := PublicKeyFromPrivate(kp.PrivateKey)
	if err != nil {
		t.Fatalf("PublicKeyFromPrivate: %v", err)
	}
	if derivedPub != kp.PublicKey {
		t.Fatalf("derived public key mismatch: got %q want %q", derivedPub, kp.PublicKey)
	}

	plain := []byte(`{"secrets":[{"path":"prod/stripe","data":{"api_key":"sk_live_test_123"}}]}`)
	encrypted, err := Encrypt(KindKVLogical, kp.PublicKey, plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Contains(encrypted, []byte("sk_live_test_123")) {
		t.Fatal("plaintext leaked into encrypted envelope")
	}

	kind, decrypted, env, err := Decrypt(kp.PrivateKey, encrypted)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if kind != KindKVLogical {
		t.Fatalf("unexpected kind %q", kind)
	}
	if env.RecipientPub != kp.PublicKey {
		t.Fatalf("unexpected recipient pub %q", env.RecipientPub)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("decrypted mismatch: got %q want %q", decrypted, plain)
	}
}

func TestDecryptWrongKeyFails(t *testing.T) {
	kp1, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	encrypted, err := Encrypt(KindRaftSnapshot, kp1.PublicKey, []byte("raft-binary-data"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Decrypt(kp2.PrivateKey, encrypted); err == nil {
		t.Fatal("expected decryption with wrong private key to fail")
	}
}

func TestDecryptTamperedHeaderFails(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := Encrypt(KindKVLogical, kp.PublicKey, []byte("secret-payload"))
	if err != nil {
		t.Fatal(err)
	}

	var env Envelope
	if err := json.Unmarshal(encrypted, &env); err != nil {
		t.Fatal(err)
	}
	env.Kind = KindRaftSnapshot // Tamper AAD-authenticated header field
	tampered, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, _, err := Decrypt(kp.PrivateKey, tampered); err == nil {
		t.Fatal("expected decryption to fail when header AAD is tampered")
	}
}
