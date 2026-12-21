package crypto

import (
	"bytes"
	"encoding/base32"
	"testing"
	"time"
)

func TestArgon2idPasswordRoundTrip(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("expected error for password < 12 chars")
	}

	hash, err := HashPassword("Sup3rS3cure#Passphrase!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}

	ok, err := VerifyPassword("Sup3rS3cure#Passphrase!", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password verification, got ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword("WrongPassphrase123!", hash)
	if err != nil || ok {
		t.Fatalf("expected invalid password rejection, got ok=%v err=%v", ok, err)
	}
}

func TestTOTPRFC6238AndSkew(t *testing.T) {
	// RFC 6238 SHA1 test secret: ASCII "12345678901234567890"
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))

	// RFC 6238 Appendix B: time = 59s -> 8-digit 94287082, 6-digit = 287082
	code, err := GenerateTOTPCode(secret, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode failed: %v", err)
	}
	if code != "287082" {
		t.Fatalf("expected RFC 6238 6-digit code 287082, got %s", code)
	}

	// Exact time step match
	step, ok := VerifyTOTP(secret, code, time.Unix(59, 0).UTC())
	if !ok || step != 1 {
		t.Fatalf("expected ok=true step=1, got ok=%v step=%d", ok, step)
	}

	// +30s skew match (still step 1)
	step, ok = VerifyTOTP(secret, code, time.Unix(89, 0).UTC())
	if !ok || step != 1 {
		t.Fatalf("expected skew match at +30s, got ok=%v step=%d", ok, step)
	}

	// +65s out of skew window
	if _, ok := VerifyTOTP(secret, code, time.Unix(125, 0).UTC()); ok {
		t.Fatal("expected code outside skew window to fail")
	}
}

func TestRecoveryCodes(t *testing.T) {
	plain, hashes, err := GenerateRecoveryCodes(8)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes failed: %v", err)
	}
	if len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("expected 8 codes, got %d / %d", len(plain), len(hashes))
	}

	idx, ok := VerifyRecoveryCode(plain[3], hashes)
	if !ok || idx != 3 {
		t.Fatalf("expected match at index 3, got idx=%d ok=%v", idx, ok)
	}

	// Dashless & lowercase input should also normalize cleanly
	idx, ok = VerifyRecoveryCode("  "+plain[5]+"  ", hashes)
	if !ok || idx != 5 {
		t.Fatalf("expected match at index 5, got idx=%d ok=%v", idx, ok)
	}

	if _, ok := VerifyRecoveryCode("AAAA-BBBB-CCCC", hashes); ok {
		t.Fatal("expected invalid recovery code to fail")
	}
}

func TestEncryptDecryptAtRest(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	pt := []byte("JBSWY3DPEHPK3PXP")
	enc, err := EncryptAtRest(key, pt)
	if err != nil {
		t.Fatalf("EncryptAtRest failed: %v", err)
	}
	dec, err := DecryptAtRest(key, enc)
	if err != nil {
		t.Fatalf("DecryptAtRest failed: %v", err)
	}
	if !bytes.Equal(dec, pt) {
		t.Fatalf("mismatch: got %q want %q", dec, pt)
	}

	wrongKey := bytes.Repeat([]byte{0x99}, 32)
	if _, err := DecryptAtRest(wrongKey, enc); err == nil {
		t.Fatal("expected decryption with wrong key to fail")
	}
}

func TestEnsureTLSConfigAutoGen(t *testing.T) {
	dir := t.TempDir()
	tlsCfg, fp1, err := EnsureTLSConfig("", "", dir, []string{"203.0.113.10", "vpn.local"}, "")
	if err != nil {
		t.Fatalf("EnsureTLSConfig failed: %v", err)
	}
	if tlsCfg == nil || len(fp1) != 64 {
		t.Fatalf("unexpected tlsCfg or fingerprint len=%d", len(fp1))
	}

	// Second call must reuse existing cert with identical fingerprint
	_, fp2, err := EnsureTLSConfig("", "", dir, nil, "")
	if err != nil {
		t.Fatalf("second EnsureTLSConfig failed: %v", err)
	}
	if fp1 != fp2 {
		t.Fatalf("expected persisted cert fingerprint %s, got %s", fp1, fp2)
	}
}
