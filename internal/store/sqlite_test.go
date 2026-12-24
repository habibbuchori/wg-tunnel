package store

import (
	"errors"
	"testing"
	"time"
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

func TestHealthBucketsRollupAndOutages(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	if _, err := s.CreateRelay(RelayRecord{ID: "rel-h1", PortA: 40010, PortB: 45010, Enabled: true}); err != nil {
		t.Fatalf("CreateRelay failed: %v", err)
	}

	// Base timestamp aligned to 900s boundary
	oldSlot := int64(1700000100/900) * 900
	recentSlot := oldSlot + 26*3600 // 26h later

	// Upsert two 60s buckets in same old 900s window + one recent 60s bucket
	if err := s.UpsertHealthBuckets([]HealthBucket{
		{
			RelayID: "rel-h1", Side: "A", Granularity: 60, BucketTS: oldSlot + 60,
			SamplesTotal: 4, SamplesOnline: 4,
			RttSumMs: 20, RttCount: 2, RttMinMs: 8, RttMaxMs: 12,
			JitterSumMs: 2, JitterCount: 2, RxDataPkts: 100, LostPkts: 2, RoamCount: 1,
		},
		{
			RelayID: "rel-h1", Side: "A", Granularity: 60, BucketTS: oldSlot + 120,
			SamplesTotal: 4, SamplesOnline: 2,
			RttSumMs: 30, RttCount: 1, RttMinMs: 30, RttMaxMs: 30,
			RxDataPkts: 50, LostPkts: 3, RoamCount: 0,
		},
		{
			RelayID: "rel-h1", Side: "A", Granularity: 60, BucketTS: recentSlot,
			SamplesTotal: 4, SamplesOnline: 4,
			RttSumMs: 10, RttCount: 1, RttMinMs: 10, RttMaxMs: 10,
		},
	}); err != nil {
		t.Fatalf("UpsertHealthBuckets failed: %v", err)
	}

	// Record & resolve outage (idempotent duplicate start must not create second row)
	if err := s.RecordOutageStart("rel-h1", "A", recentSlot-300); err != nil {
		t.Fatalf("RecordOutageStart failed: %v", err)
	}
	if err := s.RecordOutageStart("rel-h1", "A", recentSlot-200); err != nil {
		t.Fatalf("duplicate RecordOutageStart failed: %v", err)
	}
	open, err := s.ListOpenOutages()
	if err != nil || open["rel-h1:A"] != recentSlot-300 {
		t.Fatalf("unexpected open outages: %+v err=%v", open, err)
	}
	if err := s.ResolveOpenOutage("rel-h1", "A", recentSlot-120); err != nil {
		t.Fatalf("ResolveOpenOutage failed: %v", err)
	}

	outages, err := s.QueryOutages(recentSlot-3600, "rel-h1", 50)
	if err != nil || len(outages) != 1 || outages[0].DurationSec != 180 {
		t.Fatalf("unexpected resolved outages: %+v err=%v", outages, err)
	}

	// Rollup 60s buckets older than recentSlot-24h into 900s
	if err := s.RollupAndPruneHealthData(recentSlot-24*3600, oldSlot-3600, oldSlot-3600); err != nil {
		t.Fatalf("RollupAndPruneHealthData failed: %v", err)
	}

	agg, err := s.QueryAggregatedHealthBuckets(oldSlot, 900, "rel-h1")
	if err != nil || len(agg) != 2 {
		t.Fatalf("expected 2 aggregated buckets (old rolled-up + recent), got %+v err=%v", agg, err)
	}
	if agg[0].SamplesTotal != 8 || agg[0].SamplesOnline != 6 || agg[0].RttMinMs != 8 || agg[0].RttMaxMs != 30 || agg[0].LostPkts != 5 {
		t.Fatalf("unexpected rolled-up bucket values: %+v", agg[0])
	}

	// Deleting relay must cascade delete buckets and outages
	if err := s.DeleteRelay("rel-h1"); err != nil {
		t.Fatalf("DeleteRelay failed: %v", err)
	}
	aggAfter, _ := s.QueryAggregatedHealthBuckets(oldSlot, 900, "rel-h1")
	outAfter, _ := s.QueryOutages(0, "rel-h1", 50)
	if len(aggAfter) != 0 || len(outAfter) != 0 {
		t.Fatalf("expected cascade delete of health data, got buckets=%d outages=%d", len(aggAfter), len(outAfter))
	}
}

func TestArchitectureModeAndVPSHubStatePersistence(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	// Default mode must be zero_knowledge
	mode, err := s.GetArchitectureMode()
	if err != nil || mode != "zero_knowledge" {
		t.Fatalf("expected default zero_knowledge, got %q err=%v", mode, err)
	}
	if _, err := s.GetVPSHubState(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for initial hub state, got %v", err)
	}

	if err := s.SetArchitectureMode("vps_hub"); err != nil {
		t.Fatalf("SetArchitectureMode failed: %v", err)
	}
	mode, _ = s.GetArchitectureMode()
	if mode != "vps_hub" {
		t.Fatalf("expected vps_hub, got %q", mode)
	}

	if err := s.SaveVPSHubState(VPSHubState{
		Enabled:       true,
		ListenPort:    40000,
		HubIP:         "10.100.0.254",
		VPNCidr:       "10.100.0.0/24",
		PrivateKeyEnc: "enc:v1:secret",
		PublicKey:     "PUBKEY_TEST",
		ConfigJSON:    `{"enforceAcl":true,"peers":[],"aclRules":[]}`,
	}); err != nil {
		t.Fatalf("SaveVPSHubState failed: %v", err)
	}

	got, err := s.GetVPSHubState()
	if err != nil || !got.Enabled || got.ListenPort != 40000 || got.PublicKey != "PUBKEY_TEST" {
		t.Fatalf("unexpected hub state: %+v err=%v", got, err)
	}

	// Clearing hub state must remove all keys
	if err := s.ClearVPSHubState(); err != nil {
		t.Fatalf("ClearVPSHubState failed: %v", err)
	}
	if _, err := s.GetVPSHubState(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after ClearVPSHubState, got %v", err)
	}
}

func TestHubTrafficFlowsUpsertQueryPruneAndClear(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	baseHour := int64(1700000400/3600) * 3600
	if err := s.UpsertHubFlows([]HubFlowRecord{
		{
			BucketTS: baseHour, SrcIP: "192.168.10.25", DstIP: "192.168.0.111",
			Proto: 6, DstPort: 443, Blocked: false,
			TxBytes: 1000, RxBytes: 5000, TxPackets: 5, RxPackets: 10,
			FirstSeen: baseHour + 10, LastSeen: baseHour + 20,
		},
		{
			BucketTS: baseHour + 3600, SrcIP: "192.168.10.25", DstIP: "192.168.0.111",
			Proto: 6, DstPort: 443, Blocked: false,
			TxBytes: 500, RxBytes: 2000, TxPackets: 2, RxPackets: 4,
			FirstSeen: baseHour + 3610, LastSeen: baseHour + 3650,
		},
		{
			BucketTS: baseHour + 3600, SrcIP: "192.168.10.25", DstIP: "192.168.0.200",
			Proto: 6, DstPort: 22, Blocked: true,
			TxBytes: 60, RxBytes: 0, TxPackets: 1, RxPackets: 0,
			FirstSeen: baseHour + 3700, LastSeen: baseHour + 3700,
		},
	}); err != nil {
		t.Fatalf("UpsertHubFlows failed: %v", err)
	}

	all, err := s.QueryHubFlows(baseHour, HubFlowFilter{BlockedFilter: "all"})
	if err != nil || len(all) != 2 {
		t.Fatalf("expected 2 aggregated flows, got %+v err=%v", all, err)
	}
	if all[0].DstPort != 443 || all[0].TxBytes != 1500 || all[0].RxBytes != 7000 {
		t.Fatalf("unexpected aggregated top flow: %+v", all[0])
	}

	blockedOnly, err := s.QueryHubFlows(baseHour, HubFlowFilter{BlockedFilter: "blocked"})
	if err != nil || len(blockedOnly) != 1 || blockedOnly[0].DstPort != 22 {
		t.Fatalf("expected 1 blocked flow on port 22, got %+v err=%v", blockedOnly, err)
	}

	if err := s.PruneHubFlows(baseHour + 3600); err != nil {
		t.Fatalf("PruneHubFlows failed: %v", err)
	}
	afterPrune, _ := s.QueryHubFlows(baseHour, HubFlowFilter{})
	if len(afterPrune) != 2 || afterPrune[0].TxBytes != 500 {
		t.Fatalf("expected old hour pruned leaving 500 txBytes, got %+v", afterPrune)
	}

	// Switching back to zero_knowledge clears hub_traffic_flows completely
	if err := s.ClearVPSHubState(); err != nil {
		t.Fatalf("ClearVPSHubState failed: %v", err)
	}
	afterClear, _ := s.QueryHubFlows(0, HubFlowFilter{})
	if len(afterClear) != 0 {
		t.Fatalf("expected 0 flows after ClearVPSHubState, got %d", len(afterClear))
	}
}

func TestAdminSessionsAndSessionPolicy(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	// Default policy
	pol, err := s.GetSessionPolicy()
	if err != nil || pol.DefaultMaxTTLSec != DefaultSessionMaxTTLSec || pol.IdleTTLSec != 0 {
		t.Fatalf("unexpected default policy: %+v err=%v", pol, err)
	}

	// Validation rejects out-of-range values
	if err := s.SetSessionPolicy(SessionPolicy{DefaultMaxTTLSec: 60, IdleTTLSec: 0}); err == nil {
		t.Fatalf("expected error for too-short DefaultMaxTTLSec")
	}
	if err := s.SetSessionPolicy(SessionPolicy{DefaultMaxTTLSec: 7200, IdleTTLSec: 300}); err == nil {
		t.Fatalf("expected error for invalid IdleTTLSec")
	}

	// Valid policy persists
	wantPol := SessionPolicy{DefaultMaxTTLSec: 7 * 86400, IdleTTLSec: 3600}
	if err := s.SetSessionPolicy(wantPol); err != nil {
		t.Fatalf("SetSessionPolicy failed: %v", err)
	}
	gotPol, err := s.GetSessionPolicy()
	if err != nil || gotPol != wantPol {
		t.Fatalf("expected policy %+v, got %+v err=%v", wantPol, gotPol, err)
	}

	// Create, read, touch, count, prune, revoke-except, delete
	now := time.Now().Unix()
	if err := s.CreateSession(SessionRecord{
		TokenHash: "hash-keep", Username: "admin", CreatedAt: now, LastSeen: now, ExpiresAt: now + 3600, IdleTTLSec: 0,
	}); err != nil {
		t.Fatalf("CreateSession keep failed: %v", err)
	}
	if err := s.CreateSession(SessionRecord{
		TokenHash: "hash-other", Username: "admin", CreatedAt: now, LastSeen: now, ExpiresAt: now + 3600, IdleTTLSec: 0,
	}); err != nil {
		t.Fatalf("CreateSession other failed: %v", err)
	}
	if err := s.CreateSession(SessionRecord{
		TokenHash: "hash-expired", Username: "admin", CreatedAt: now - 7200, LastSeen: now - 7200, ExpiresAt: now - 60, IdleTTLSec: 0,
	}); err != nil {
		t.Fatalf("CreateSession expired failed: %v", err)
	}
	if err := s.CreateSession(SessionRecord{
		TokenHash: "hash-idle", Username: "admin", CreatedAt: now - 3600, LastSeen: now - 2000, ExpiresAt: now + 3600, IdleTTLSec: 900,
	}); err != nil {
		t.Fatalf("CreateSession idle failed: %v", err)
	}

	if err := s.TouchSession("hash-keep", now+10); err != nil {
		t.Fatalf("TouchSession failed: %v", err)
	}
	rec, err := s.GetSession("hash-keep")
	if err != nil || rec.LastSeen != now+10 || rec.Username != "admin" {
		t.Fatalf("unexpected touched session: %+v err=%v", rec, err)
	}

	cnt, err := s.CountActiveSessions(now + 10)
	if err != nil || cnt != 2 {
		t.Fatalf("expected 2 active sessions, got %d err=%v", cnt, err)
	}

	if err := s.PruneExpiredSessions(now + 10); err != nil {
		t.Fatalf("PruneExpiredSessions failed: %v", err)
	}
	if _, err := s.GetSession("hash-expired"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected expired session pruned, got err=%v", err)
	}
	if _, err := s.GetSession("hash-idle"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected idle session pruned, got err=%v", err)
	}

	if err := s.UpdateSessionsIdleTTL(1800); err != nil {
		t.Fatalf("UpdateSessionsIdleTTL failed: %v", err)
	}
	rec, _ = s.GetSession("hash-keep")
	if rec.IdleTTLSec != 1800 {
		t.Fatalf("expected updated idle_ttl_sec=1800, got %d", rec.IdleTTLSec)
	}

	if err := s.DeleteSessionsExcept("hash-keep"); err != nil {
		t.Fatalf("DeleteSessionsExcept failed: %v", err)
	}
	if _, err := s.GetSession("hash-other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected hash-other revoked, got err=%v", err)
	}
	if _, err := s.GetSession("hash-keep"); err != nil {
		t.Fatalf("expected hash-keep preserved, got err=%v", err)
	}

	if err := s.DeleteSession("hash-keep"); err != nil {
		t.Fatalf("DeleteSession failed: %v", err)
	}
	if _, err := s.GetSession("hash-keep"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected hash-keep deleted, got err=%v", err)
	}

	// Verify DeleteAllSessions
	_ = s.CreateSession(SessionRecord{
		TokenHash: "hash-all", Username: "admin", CreatedAt: now, LastSeen: now, ExpiresAt: now + 3600,
	})
	if err := s.DeleteAllSessions(); err != nil {
		t.Fatalf("DeleteAllSessions failed: %v", err)
	}
	cnt, _ = s.CountActiveSessions(now)
	if cnt != 0 {
		t.Fatalf("expected 0 sessions after DeleteAllSessions, got %d", cnt)
	}
}
