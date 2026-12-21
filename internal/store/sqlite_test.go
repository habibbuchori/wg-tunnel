package store

import (
	"errors"
	"testing"
)

func TestSQLiteSetupVaultAndOptimisticLock(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	init, err := s.IsInitialized()
	if err != nil || init {
		t.Fatalf("expected uninitialized store, got init=%v err=%v", init, err)
	}

	admin := AdminConfig{
		Username:          "admin",
		PasswordHash:      "$argon2id$v=19$m=65536,t=3,p=2$salt$hash",
		TOTPSecret:        "JBSWY3DPEHPK3PXP",
		RecoveryCodeHashs: []string{"salt:hash1", "salt:hash2"},
	}
	vault := VaultBlob{
		Ciphertext: "base64ciphertext-v1",
		IV:         "base64iv-v1",
		Salt:       "base64salt-v1",
		Iterations: 600000,
	}

	if err := s.CompleteSetup(admin, vault); err != nil {
		t.Fatalf("CompleteSetup failed: %v", err)
	}
	if err := s.CompleteSetup(admin, vault); !errors.Is(err, ErrAlreadyInit) {
		t.Fatalf("expected ErrAlreadyInit on second setup, got %v", err)
	}

	gotVault, err := s.GetVault()
	if err != nil {
		t.Fatalf("GetVault failed: %v", err)
	}
	if gotVault.Version != 1 || gotVault.Ciphertext != "base64ciphertext-v1" {
		t.Fatalf("unexpected vault: %+v", gotVault)
	}

	// Update with correct version
	updated, err := s.UpdateVault(VaultBlob{
		Ciphertext: "base64ciphertext-v2",
		IV:         "base64iv-v2",
		Salt:       "base64salt-v1",
		Iterations: 600000,
	}, 1)
	if err != nil {
		t.Fatalf("UpdateVault failed: %v", err)
	}
	if updated.Version != 2 {
		t.Fatalf("expected version 2, got %d", updated.Version)
	}

	// Update with stale version -> conflict
	if _, err := s.UpdateVault(VaultBlob{Ciphertext: "stale", IV: "iv", Salt: "s", Iterations: 600000}, 1); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}
}

func TestRelayCRUDAndPortAllocation(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	a1, b1, err := s.FindFreePortPair(40000, 49999)
	if err != nil {
		t.Fatalf("FindFreePortPair failed: %v", err)
	}
	if a1 != 40000 || b1 != 45000 {
		t.Fatalf("expected symmetric pair 40000/45000, got %d/%d", a1, b1)
	}

	if _, err := s.CreateRelay(RelayRecord{ID: "r1", PortA: a1, PortB: b1, Enabled: true}); err != nil {
		t.Fatalf("CreateRelay r1 failed: %v", err)
	}

	// Cross-column collision check (using previous portB as new portA must fail)
	if _, err := s.CreateRelay(RelayRecord{ID: "r-collide", PortA: b1, PortB: 45001, Enabled: true}); !errors.Is(err, ErrPortInUse) {
		t.Fatalf("expected ErrPortInUse on cross-column collision, got %v", err)
	}

	a2, b2, err := s.FindFreePortPair(40000, 49999)
	if err != nil {
		t.Fatalf("second FindFreePortPair failed: %v", err)
	}
	if a2 != 40001 || b2 != 45001 {
		t.Fatalf("expected second pair 40001/45001, got %d/%d", a2, b2)
	}

	if _, err := s.CreateRelay(RelayRecord{ID: "r2", PortA: a2, PortB: b2, Enabled: true}); err != nil {
		t.Fatalf("CreateRelay r2 failed: %v", err)
	}

	upd, err := s.UpdateRelay("r1", false, 1024000)
	if err != nil || upd.Enabled || upd.MaxBps != 1024000 {
		t.Fatalf("UpdateRelay unexpected result: %+v err=%v", upd, err)
	}

	list, err := s.ListRelays()
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 relays, got %d err=%v", len(list), err)
	}

	if err := s.DeleteRelay("r1"); err != nil {
		t.Fatalf("DeleteRelay failed: %v", err)
	}
	if err := s.DeleteRelay("r1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	if err := s.AddAuditLog("TEST_EVENT", "ok"); err != nil {
		t.Fatalf("AddAuditLog failed: %v", err)
	}
	logs, err := s.ListAuditLogs(10)
	if err != nil || len(logs) != 1 || logs[0].EventType != "TEST_EVENT" {
		t.Fatalf("unexpected audit logs: %+v err=%v", logs, err)
	}
}
