package backup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const (
	FormatVersion   = "scrt-backup-v1"
	CipherSuite     = "x25519-hkdf-sha256-aes256gcm-gzip"
	PublicKeyPrefix = "scrtpub1_"
	SecretKeyPrefix = "scrtkey1_"

	KindKVLogical    = "kv-logical"
	KindRaftSnapshot = "raft-snapshot"

	hkdfInfo = "scrt-backup-v1-aes256gcm"
)

// KeyPair holds a formatted X25519 public/private backup keypair.
type KeyPair struct {
	PublicKey  string
	PrivateKey string
}

// Envelope is the JSON structure written to .scrtbak files.
// All header metadata is bound as AES-GCM Additional Authenticated Data (AAD).
type Envelope struct {
	Format       string    `json:"format"`
	Kind         string    `json:"kind"`
	CreatedAt    time.Time `json:"created_at"`
	Cipher       string    `json:"cipher"`
	RecipientPub string    `json:"recipient_pub"`
	EphemeralPub string    `json:"ephemeral_pub"`
	Nonce        string    `json:"nonce"`
	Ciphertext   string    `json:"ciphertext"`
}

// GenerateKeyPair creates a fresh X25519 keypair for asymmetric backup encryption.
func GenerateKeyPair() (*KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X25519 key: %w", err)
	}
	return &KeyPair{
		PublicKey:  PublicKeyPrefix + base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		PrivateKey: SecretKeyPrefix + base64.RawURLEncoding.EncodeToString(priv.Bytes()),
	}, nil
}

// PublicKeyFromPrivate derives the matching scrtpub1_ public key from a scrtkey1_ private key.
func PublicKeyFromPrivate(privateKey string) (string, error) {
	priv, err := parsePrivateKey(privateKey)
	if err != nil {
		return "", err
	}
	return PublicKeyPrefix + base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// ResolveKeyMaterial loads a key string directly, or from a file path if prefixed with "@",
// or if the value is an existing file path on disk.
func ResolveKeyMaterial(input string) (string, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return "", errors.New("key material is empty")
	}
	if strings.HasPrefix(s, "@") {
		raw, err := os.ReadFile(strings.TrimPrefix(s, "@"))
		if err != nil {
			return "", fmt.Errorf("read key file: %w", err)
		}
		return extractKeyLine(string(raw)), nil
	}
	if strings.HasPrefix(s, PublicKeyPrefix) || strings.HasPrefix(s, SecretKeyPrefix) {
		return s, nil
	}
	if info, err := os.Stat(s); err == nil && !info.IsDir() {
		raw, err := os.ReadFile(s)
		if err != nil {
			return "", fmt.Errorf("read key file %q: %w", s, err)
		}
		return extractKeyLine(string(raw)), nil
	}
	return s, nil
}

func extractKeyLine(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		return t
	}
	return strings.TrimSpace(raw)
}

// Encrypt compresses plaintext with gzip and encrypts it to recipientPub using
// ephemeral-static X25519 + HKDF-SHA256 + AES-256-GCM.
func Encrypt(kind, recipientPub string, plaintext []byte) ([]byte, error) {
	if kind == "" {
		return nil, errors.New("backup kind is required")
	}
	pub, normalizedPub, err := parsePublicKey(recipientPub)
	if err != nil {
		return nil, err
	}

	ephem, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral X25519 key: %w", err)
	}
	shared, err := ephem.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("x25519 key exchange: %w", err)
	}

	// Bind both ephemeral and recipient public keys into the HKDF salt.
	salt := append(append([]byte(nil), ephem.PublicKey().Bytes()...), pub.Bytes()...)
	aesKey, err := hkdf.Key(sha256.New, shared, salt, hkdfInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("derive encryption key: %w", err)
	}

	var compressed bytes.Buffer
	gz, err := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := gz.Write(plaintext); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	env := Envelope{
		Format:       FormatVersion,
		Kind:         kind,
		CreatedAt:    time.Now().UTC().Truncate(time.Second),
		Cipher:       CipherSuite,
		RecipientPub: normalizedPub,
		EphemeralPub: base64.RawURLEncoding.EncodeToString(ephem.PublicKey().Bytes()),
		Nonce:        base64.RawURLEncoding.EncodeToString(nonce),
	}
	aad := envelopeAAD(env)
	ciphertext := gcm.Seal(nil, nonce, compressed.Bytes(), aad)
	env.Ciphertext = base64.RawURLEncoding.EncodeToString(ciphertext)

	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Decrypt authenticates and decrypts an Envelope produced by Encrypt using privateKey.
func Decrypt(privateKey string, envelopeBytes []byte) (kind string, plaintext []byte, env Envelope, err error) {
	priv, err := parsePrivateKey(privateKey)
	if err != nil {
		return "", nil, Envelope{}, err
	}
	if err := json.Unmarshal(envelopeBytes, &env); err != nil {
		return "", nil, Envelope{}, fmt.Errorf("parse backup envelope: %w", err)
	}
	if env.Format != FormatVersion {
		return "", nil, env, fmt.Errorf("unsupported backup format %q (expected %q)", env.Format, FormatVersion)
	}
	if env.Cipher != CipherSuite {
		return "", nil, env, fmt.Errorf("unsupported cipher suite %q", env.Cipher)
	}

	expectedPub := PublicKeyPrefix + base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	if env.RecipientPub != expectedPub {
		return "", nil, env, errors.New("private key does not match this backup's recipient public key")
	}

	ephemBytes, err := base64.RawURLEncoding.DecodeString(env.EphemeralPub)
	if err != nil {
		return "", nil, env, fmt.Errorf("decode ephemeral public key: %w", err)
	}
	ephemPub, err := ecdh.X25519().NewPublicKey(ephemBytes)
	if err != nil {
		return "", nil, env, fmt.Errorf("invalid ephemeral public key: %w", err)
	}

	nonce, err := base64.RawURLEncoding.DecodeString(env.Nonce)
	if err != nil {
		return "", nil, env, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return "", nil, env, fmt.Errorf("decode ciphertext: %w", err)
	}

	shared, err := priv.ECDH(ephemPub)
	if err != nil {
		return "", nil, env, fmt.Errorf("x25519 key exchange: %w", err)
	}
	salt := append(append([]byte(nil), ephemPub.Bytes()...), priv.PublicKey().Bytes()...)
	aesKey, err := hkdf.Key(sha256.New, shared, salt, hkdfInfo, 32)
	if err != nil {
		return "", nil, env, fmt.Errorf("derive decryption key: %w", err)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", nil, env, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", nil, env, err
	}
	if len(nonce) != gcm.NonceSize() {
		return "", nil, env, fmt.Errorf("invalid nonce length %d", len(nonce))
	}

	compressed, err := gcm.Open(nil, nonce, ciphertext, envelopeAAD(env))
	if err != nil {
		return "", nil, env, errors.New("backup decryption failed (wrong key or tampered file)")
	}

	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", nil, env, fmt.Errorf("gunzip backup payload: %w", err)
	}
	defer gz.Close()

	// Cap decompressed output at 256 MiB as a safety guard against zip bombs.
	const maxPlaintext = 256 << 20
	plain, err := io.ReadAll(io.LimitReader(gz, maxPlaintext+1))
	if err != nil {
		return "", nil, env, fmt.Errorf("decompress backup payload: %w", err)
	}
	if len(plain) > maxPlaintext {
		return "", nil, env, errors.New("backup payload exceeds maximum supported size (256 MiB)")
	}

	return env.Kind, plain, env, nil
}

func envelopeAAD(env Envelope) []byte {
	return []byte(strings.Join([]string{
		env.Format,
		env.Kind,
		env.CreatedAt.UTC().Format(time.RFC3339),
		env.Cipher,
		env.RecipientPub,
		env.EphemeralPub,
	}, "|"))
}

func parsePublicKey(raw string) (*ecdh.PublicKey, string, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, PublicKeyPrefix) {
		return nil, "", fmt.Errorf("invalid public key: must start with %q", PublicKeyPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, PublicKeyPrefix))
	if err != nil {
		return nil, "", fmt.Errorf("decode public key: %w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return nil, "", fmt.Errorf("invalid X25519 public key: %w", err)
	}
	return pub, PublicKeyPrefix + base64.RawURLEncoding.EncodeToString(pub.Bytes()), nil
}

func parsePrivateKey(raw string) (*ecdh.PrivateKey, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, SecretKeyPrefix) {
		return nil, fmt.Errorf("invalid private key: must start with %q", SecretKeyPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, SecretKeyPrefix))
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	priv, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 private key: %w", err)
	}
	return priv, nil
}
