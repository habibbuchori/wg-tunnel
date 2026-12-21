package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 2
	argonKeyLen  uint32 = 32
	argonSaltLen        = 16

	totpStepSeconds = 30
	totpDigits      = 6
)

// HashPassword hashes a plaintext password with Argon2id in PHC string format.
func HashPassword(password string) (string, error) {
	if len(password) < 12 {
		return "", errors.New("password must be at least 12 characters")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// VerifyPassword verifies a plaintext password against a PHC-formatted Argon2id hash.
func VerifyPassword(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false, fmt.Errorf("parse version: %w", err)
	}
	if version != argon2.Version {
		return false, errors.New("incompatible argon2 version")
	}

	var memory, iterations uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil {
		return false, fmt.Errorf("parse params: %w", err)
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("decode salt: %w", err)
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, fmt.Errorf("decode hash: %w", err)
	}

	actualHash := argon2.IDKey([]byte(password), salt, iterations, memory, threads, uint32(len(expectedHash)))
	if subtle.ConstantTimeCompare(actualHash, expectedHash) == 1 {
		return true, nil
	}
	return false, nil
}

// GenerateTOTPSecret creates a 160-bit random secret encoded as unpadded uppercase Base32.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate totp secret: %w", err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

// BuildOTPAuthURI constructs a standard otpauth:// URI for authenticator apps.
func BuildOTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// GenerateTOTPCode generates a 6-digit RFC 6238 TOTP code for time t.
func GenerateTOTPCode(secret string, t time.Time) (string, error) {
	step := t.Unix() / totpStepSeconds
	return generateHOTP(secret, uint64(step))
}

func generateHOTP(secret string, counter uint64) (string, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(norm)
	if err != nil {
		// Also accept padded base32
		key, err = base32.StdEncoding.DecodeString(norm)
		if err != nil {
			return "", fmt.Errorf("decode totp secret: %w", err)
		}
	}

	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	codeInt := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	mod := uint32(1)
	for i := 0; i < totpDigits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%06d", codeInt%mod), nil
}

// VerifyTOTP checks code against steps [current-1, current, current+1] (±30s skew)
// using constant-time comparison and returns the matched step index for replay tracking.
func VerifyTOTP(secret, code string, now time.Time) (int64, bool) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(cleaned) != totpDigits {
		return 0, false
	}
	baseStep := now.Unix() / totpStepSeconds
	for _, delta := range []int64{-1, 0, 1} {
		step := baseStep + delta
		if step < 0 {
			continue
		}
		expected, err := generateHOTP(secret, uint64(step))
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(cleaned), []byte(expected)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// GenerateRecoveryCodes produces n random single-use recovery codes (XXXX-XXXX-XXXX)
// along with their salted SHA-256 hashes (format "<hexSalt>:<hexHash>").
func GenerateRecoveryCodes(n int) (plain []string, hashes []string, err error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // unambiguous base32-like set
	plain = make([]string, 0, n)
	hashes = make([]string, 0, n)

	for i := 0; i < n; i++ {
		raw := make([]byte, 12)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, fmt.Errorf("generate recovery code: %w", err)
		}
		chars := make([]byte, 12)
		for j := 0; j < 12; j++ {
			chars[j] = alphabet[int(raw[j])%len(alphabet)]
		}
		code := fmt.Sprintf("%s-%s-%s", string(chars[0:4]), string(chars[4:8]), string(chars[8:12]))

		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return nil, nil, fmt.Errorf("generate recovery salt: %w", err)
		}
		h := hashRecoveryCode(code, salt)
		plain = append(plain, code)
		hashes = append(hashes, hex.EncodeToString(salt)+":"+hex.EncodeToString(h))
	}
	return plain, hashes, nil
}

func hashRecoveryCode(code string, salt []byte) []byte {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(norm))
	return mac.Sum(nil)
}

// VerifyRecoveryCode checks a user-supplied recovery code against stored hashes.
func VerifyRecoveryCode(code string, hashes []string) (int, bool) {
	for idx, entry := range hashes {
		parts := strings.SplitN(entry, ":", 2)
		if len(parts) != 2 {
			continue
		}
		salt, err1 := hex.DecodeString(parts[0])
		expected, err2 := hex.DecodeString(parts[1])
		if err1 != nil || err2 != nil {
			continue
		}
		actual := hashRecoveryCode(code, salt)
		if subtle.ConstantTimeCompare(actual, expected) == 1 {
			return idx, true
		}
	}
	return -1, false
}

// EncryptAtRest encrypts plaintext using AES-256-GCM with a 32-byte key.
// Output format is "enc:v1:<base64(nonce||ciphertext)>".
func EncryptAtRest(key32 []byte, plaintext []byte) (string, error) {
	if len(key32) != 32 {
		return "", errors.New("key must be 32 bytes")
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, plaintext, nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(ct), nil
}

// DecryptAtRest decrypts a value produced by EncryptAtRest.
func DecryptAtRest(key32 []byte, encoded string) ([]byte, error) {
	if len(key32) != 32 {
		return nil, errors.New("key must be 32 bytes")
	}
	if !strings.HasPrefix(encoded, "enc:v1:") {
		return nil, errors.New("unexpected encrypted value prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "enc:v1:"))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}

// RandomTokenHex generates n cryptographically random bytes encoded as lowercase hex.
func RandomTokenHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
