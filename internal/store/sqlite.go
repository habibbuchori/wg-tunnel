package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotInitialized  = errors.New("panel not initialized")
	ErrAlreadyInit     = errors.New("panel already initialized")
	ErrVersionConflict = errors.New("vault version conflict")
	ErrNotFound        = errors.New("record not found")
	ErrPortInUse       = errors.New("requested relay port already in use")
	ErrNoFreePorts     = errors.New("no free relay port pairs available")
)

type AdminConfig struct {
	Username          string
	PasswordHash      string
	TOTPSecret        string
	RecoveryCodeHashs []string
	CreatedAt         string
	UpdatedAt         string
}

type VaultBlob struct {
	Ciphertext string `json:"ciphertext"`
	IV         string `json:"iv"`
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations"`
	Version    int    `json:"version"`
	UpdatedAt  string `json:"updatedAt"`
}

type RelayRecord struct {
	ID        string `json:"id"`
	PortA     int    `json:"portA"`
	PortB     int    `json:"portB"`
	Enabled   bool   `json:"enabled"`
	MaxBps    int64  `json:"maxBps"`
	CreatedAt string `json:"createdAt"`
}

type AuditLog struct {
	ID        int64  `json:"id"`
	EventType string `json:"eventType"`
	Detail    string `json:"detail"`
	CreatedAt string `json:"createdAt"`
}

// HealthBucket stores strictly anonymous per-(relay_id, side) time-series telemetry.
// Zero node names, peer IP addresses, or WireGuard keys are ever stored.
type HealthBucket struct {
	RelayID       string  `json:"relayId"`
	Side          string  `json:"side"` // "A" or "B"
	Granularity   int64   `json:"granularity,omitempty"`
	BucketTS      int64   `json:"bucketTs"`
	SamplesTotal  int     `json:"samplesTotal"`
	SamplesOnline int     `json:"samplesOnline"`
	RttSumMs      float64 `json:"rttSumMs"`
	RttCount      int     `json:"rttCount"`
	RttMinMs      float64 `json:"rttMinMs"`
	RttMaxMs      float64 `json:"rttMaxMs"`
	JitterSumMs   float64 `json:"jitterSumMs"`
	JitterCount   int     `json:"jitterCount"`
	RxDataPkts    int64   `json:"rxDataPkts"`
	LostPkts      int64   `json:"lostPkts"`
	RoamCount     int64   `json:"roamCount"`
	RxBytes       int64   `json:"rxBytes"`
	TxBytes       int64   `json:"txBytes"`
}

// OutageEvent records an anonymous connectivity outage transition on (relay_id, side).
// EndedAt == 0 indicates the outage is currently ongoing.
type OutageEvent struct {
	ID          int64  `json:"id"`
	RelayID     string `json:"relayId"`
	Side        string `json:"side"`
	StartedAt   int64  `json:"startedAt"`
	EndedAt     int64  `json:"endedAt"`
	DurationSec int64  `json:"durationSec"`
}

// VPSHubState persists the userspace WireGuard Hub configuration ONLY when the admin
// explicitly chooses architecture_mode = "vps_hub". In "zero_knowledge" mode this table is empty.
type VPSHubState struct {
	Enabled       bool   `json:"enabled"`
	ListenPort    int    `json:"listenPort"`
	HubIP         string `json:"hubIp"`
	VPNCidr       string `json:"vpnCidr"`
	PrivateKeyEnc string `json:"-"`
	PublicKey     string `json:"publicKey"`
	ConfigJSON    string `json:"configJson"`
	UpdatedAt     string `json:"updatedAt"`
}

const (
	DefaultSessionMaxTTLSec int64 = 24 * 3600      // 24 hours
	MinSessionMaxTTLSec     int64 = 3600           // 1 hour
	MaxSessionMaxTTLSec     int64 = 30 * 24 * 3600 // 30 days
	MinSessionIdleTTLSec    int64 = 900            // 15 minutes (0 = disabled, follows expires_at)
)

// SessionRecord stores a hashed admin login session in SQLite so sessions survive
// browser refreshes and VPS restarts. Plaintext session tokens are never persisted.
type SessionRecord struct {
	TokenHash  string
	Username   string
	CreatedAt  int64
	LastSeen   int64
	ExpiresAt  int64
	IdleTTLSec int64
}

// SessionPolicy stores configurable login session TTL defaults in system_settings.
type SessionPolicy struct {
	DefaultMaxTTLSec int64 `json:"defaultMaxTtlSec"`
	IdleTTLSec       int64 `json:"idleTtlSec"`
}

// HubFlowRecord stores an aggregated IP/port traffic flow bucket for vps_hub mode.
// Strictly wiped when switching back to zero_knowledge mode.
type HubFlowRecord struct {
	BucketTS  int64  `json:"bucketTs,omitempty"`
	SrcIP     string `json:"srcIp"`
	DstIP     string `json:"dstIp"`
	Proto     int    `json:"proto"`
	DstPort   int    `json:"dstPort"`
	Blocked   bool   `json:"blocked"`
	TxBytes   int64  `json:"txBytes"`
	RxBytes   int64  `json:"rxBytes"`
	TxPackets int64  `json:"txPackets"`
	RxPackets int64  `json:"rxPackets"`
	FirstSeen int64  `json:"firstSeen"`
	LastSeen  int64  `json:"lastSeen"`
}

// HubFlowFilter filters aggregated hub traffic flows.
type HubFlowFilter struct {
	SrcIP         string
	DstIP         string
	DstPort       int    // 0 = any
	Proto         int    // 0 = any
	BlockedFilter string // "all" | "allowed" | "blocked"
	Limit         int
}

// Store wraps pure-Go SQLite persistence.
// It stores ONLY encrypted vault blobs, admin auth records, opaque relay port pairs,
// and minimal security audit events — zero plaintext VPN keys or node metadata.
type Store struct {
	db *sql.DB
}

// Open opens or creates the SQLite database inside dataDir and applies migrations.
func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	dbPath := filepath.Join(dataDir, "wg-panel.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %s: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate sqlite: %w", err)
	}

	// Best-effort restrict file permissions (0600 on Unix).
	_ = os.Chmod(dbPath, 0o600)
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS admin_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	username TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	totp_secret TEXT NOT NULL,
	recovery_codes_json TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_blob (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	ciphertext TEXT NOT NULL,
	iv TEXT NOT NULL,
	salt TEXT NOT NULL,
	iterations INTEGER NOT NULL,
	version INTEGER NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS relays (
	id TEXT PRIMARY KEY,
	port_a INTEGER NOT NULL UNIQUE,
	port_b INTEGER NOT NULL UNIQUE,
	enabled INTEGER NOT NULL DEFAULT 1,
	max_bps INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	CHECK (port_a <> port_b)
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	event_type TEXT NOT NULL,
	detail TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS relay_health_buckets (
	relay_id TEXT NOT NULL,
	side TEXT NOT NULL CHECK (side IN ('A', 'B')),
	granularity INTEGER NOT NULL DEFAULT 60,
	bucket_ts INTEGER NOT NULL,
	samples_total INTEGER NOT NULL DEFAULT 0,
	samples_online INTEGER NOT NULL DEFAULT 0,
	rtt_sum_ms REAL NOT NULL DEFAULT 0,
	rtt_count INTEGER NOT NULL DEFAULT 0,
	rtt_min_ms REAL NOT NULL DEFAULT -1,
	rtt_max_ms REAL NOT NULL DEFAULT -1,
	jitter_sum_ms REAL NOT NULL DEFAULT 0,
	jitter_count INTEGER NOT NULL DEFAULT 0,
	rx_data_pkts INTEGER NOT NULL DEFAULT 0,
	lost_pkts INTEGER NOT NULL DEFAULT 0,
	roam_count INTEGER NOT NULL DEFAULT 0,
	rx_bytes INTEGER NOT NULL DEFAULT 0,
	tx_bytes INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (relay_id, side, granularity, bucket_ts),
	FOREIGN KEY (relay_id) REFERENCES relays(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_relay_health_buckets_ts ON relay_health_buckets(bucket_ts);

CREATE TABLE IF NOT EXISTS relay_outages (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	relay_id TEXT NOT NULL,
	side TEXT NOT NULL CHECK (side IN ('A', 'B')),
	started_at INTEGER NOT NULL,
	ended_at INTEGER NOT NULL DEFAULT 0,
	duration_sec INTEGER NOT NULL DEFAULT 0,
	FOREIGN KEY (relay_id) REFERENCES relays(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_relay_outages_relay_side ON relay_outages(relay_id, side, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_relay_outages_started ON relay_outages(started_at DESC);

CREATE TABLE IF NOT EXISTS system_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vps_hub_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	enabled INTEGER NOT NULL DEFAULT 0,
	listen_port INTEGER NOT NULL DEFAULT 40000,
	hub_ip TEXT NOT NULL DEFAULT '10.100.0.254',
	vpn_cidr TEXT NOT NULL DEFAULT '10.100.0.0/24',
	private_key_enc TEXT NOT NULL DEFAULT '',
	public_key TEXT NOT NULL DEFAULT '',
	config_json TEXT NOT NULL DEFAULT '{}',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_traffic_flows (
	bucket_ts INTEGER NOT NULL,
	src_ip TEXT NOT NULL,
	dst_ip TEXT NOT NULL,
	proto INTEGER NOT NULL,
	dst_port INTEGER NOT NULL,
	blocked INTEGER NOT NULL DEFAULT 0,
	tx_bytes INTEGER NOT NULL DEFAULT 0,
	rx_bytes INTEGER NOT NULL DEFAULT 0,
	tx_packets INTEGER NOT NULL DEFAULT 0,
	rx_packets INTEGER NOT NULL DEFAULT 0,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	PRIMARY KEY (bucket_ts, src_ip, dst_ip, proto, dst_port, blocked)
);

CREATE INDEX IF NOT EXISTS idx_hub_traffic_flows_bucket ON hub_traffic_flows(bucket_ts);
CREATE INDEX IF NOT EXISTS idx_hub_traffic_flows_last_seen ON hub_traffic_flows(last_seen DESC);

CREATE TABLE IF NOT EXISTS admin_sessions (
	token_hash TEXT PRIMARY KEY,
	username TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	idle_ttl_sec INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);
`
	_, err := s.db.Exec(schema)
	return err
}

func (s *Store) IsInitialized() (bool, error) {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM admin_config WHERE id = 1`).Scan(&count); err != nil {
		return false, err
	}
	return count == 1, nil
}

// CompleteSetup atomically persists initial admin credentials and encrypted vault blob.
func (s *Store) CompleteSetup(admin AdminConfig, vault VaultBlob) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	var count int
	if err = tx.QueryRow(`SELECT COUNT(1) FROM admin_config WHERE id = 1`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		err = ErrAlreadyInit
		return err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	recJSON, mErr := json.Marshal(admin.RecoveryCodeHashs)
	if mErr != nil {
		err = mErr
		return err
	}

	if _, err = tx.Exec(`
		INSERT INTO admin_config (id, username, password_hash, totp_secret, recovery_codes_json, created_at, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?)`,
		admin.Username, admin.PasswordHash, admin.TOTPSecret, string(recJSON), now, now,
	); err != nil {
		return err
	}

	if _, err = tx.Exec(`
		INSERT INTO vault_blob (id, ciphertext, iv, salt, iterations, version, updated_at)
		VALUES (1, ?, ?, ?, ?, 1, ?)`,
		vault.Ciphertext, vault.IV, vault.Salt, vault.Iterations, now,
	); err != nil {
		return err
	}

	if _, err = tx.Exec(`INSERT INTO audit_logs (event_type, detail, created_at) VALUES (?, ?, ?)`,
		"SETUP_COMPLETE", "Initial admin and zero-knowledge vault initialized", now,
	); err != nil {
		return err
	}

	return tx.Commit()
}

func (s *Store) GetAdmin() (*AdminConfig, error) {
	var a AdminConfig
	var recJSON string
	err := s.db.QueryRow(`
		SELECT username, password_hash, totp_secret, recovery_codes_json, created_at, updated_at
		FROM admin_config WHERE id = 1`).
		Scan(&a.Username, &a.PasswordHash, &a.TOTPSecret, &recJSON, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotInitialized
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(recJSON), &a.RecoveryCodeHashs); err != nil {
		return nil, fmt.Errorf("parse recovery codes json: %w", err)
	}
	return &a, nil
}

func (s *Store) UpdatePassword(newHash string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec(`UPDATE admin_config SET password_hash = ?, updated_at = ? WHERE id = 1`, newHash, now)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotInitialized
	}
	return nil
}

func (s *Store) UpdateRecoveryCodes(hashes []string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	recJSON, err := json.Marshal(hashes)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE admin_config SET recovery_codes_json = ?, updated_at = ? WHERE id = 1`, string(recJSON), now)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotInitialized
	}
	return nil
}

func (s *Store) GetVault() (*VaultBlob, error) {
	var v VaultBlob
	err := s.db.QueryRow(`
		SELECT ciphertext, iv, salt, iterations, version, updated_at
		FROM vault_blob WHERE id = 1`).
		Scan(&v.Ciphertext, &v.IV, &v.Salt, &v.Iterations, &v.Version, &v.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotInitialized
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// UpdateVault performs an optimistic concurrency update of the encrypted vault blob.
func (s *Store) UpdateVault(blob VaultBlob, expectedVersion int) (*VaultBlob, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	nextVersion := expectedVersion + 1
	res, err := s.db.Exec(`
		UPDATE vault_blob
		SET ciphertext = ?, iv = ?, salt = ?, iterations = ?, version = ?, updated_at = ?
		WHERE id = 1 AND version = ?`,
		blob.Ciphertext, blob.IV, blob.Salt, blob.Iterations, nextVersion, now, expectedVersion,
	)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		init, initErr := s.IsInitialized()
		if initErr == nil && !init {
			return nil, ErrNotInitialized
		}
		return nil, ErrVersionConflict
	}
	blob.Version = nextVersion
	blob.UpdatedAt = now
	return &blob, nil
}

func (s *Store) ListRelays() ([]RelayRecord, error) {
	rows, err := s.db.Query(`SELECT id, port_a, port_b, enabled, max_bps, created_at FROM relays ORDER BY port_a ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]RelayRecord, 0)
	for rows.Next() {
		var r RelayRecord
		var enabledInt int
		if err := rows.Scan(&r.ID, &r.PortA, &r.PortB, &enabledInt, &r.MaxBps, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = enabledInt != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetRelay(id string) (*RelayRecord, error) {
	var r RelayRecord
	var enabledInt int
	err := s.db.QueryRow(`SELECT id, port_a, port_b, enabled, max_bps, created_at FROM relays WHERE id = ?`, id).
		Scan(&r.ID, &r.PortA, &r.PortB, &enabledInt, &r.MaxBps, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Enabled = enabledInt != 0
	return &r, nil
}

func (s *Store) CreateRelay(r RelayRecord) (*RelayRecord, error) {
	if r.PortA == r.PortB {
		return nil, errors.New("portA and portB must be distinct")
	}
	if r.CreatedAt == "" {
		r.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}

	// Ensure neither portA nor portB collides with any existing port_a or port_b.
	var conflict int
	err := s.db.QueryRow(`
		SELECT COUNT(1) FROM relays
		WHERE port_a IN (?, ?) OR port_b IN (?, ?)`,
		r.PortA, r.PortB, r.PortA, r.PortB,
	).Scan(&conflict)
	if err != nil {
		return nil, err
	}
	if conflict > 0 {
		return nil, ErrPortInUse
	}

	enabledInt := 0
	if r.Enabled {
		enabledInt = 1
	}
	_, err = s.db.Exec(`
		INSERT INTO relays (id, port_a, port_b, enabled, max_bps, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		r.ID, r.PortA, r.PortB, enabledInt, r.MaxBps, r.CreatedAt,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrPortInUse
		}
		return nil, err
	}
	return &r, nil
}

func (s *Store) UpdateRelay(id string, enabled bool, maxBps int64) (*RelayRecord, error) {
	enabledInt := 0
	if enabled {
		enabledInt = 1
	}
	res, err := s.db.Exec(`UPDATE relays SET enabled = ?, max_bps = ? WHERE id = ?`, enabledInt, maxBps, id)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, ErrNotFound
	}
	return s.GetRelay(id)
}

func (s *Store) DeleteRelay(id string) error {
	res, err := s.db.Exec(`DELETE FROM relays WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// FindFreePortPair allocates a free (portA, portB) pair where portA is chosen from
// the lower half [minPort, mid] and portB from the upper half [mid+1, maxPort].
func (s *Store) FindFreePortPair(minPort, maxPort int) (int, int, error) {
	used := make(map[int]struct{})
	rows, err := s.db.Query(`SELECT port_a, port_b FROM relays`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var a, b int
		if err := rows.Scan(&a, &b); err != nil {
			return 0, 0, err
		}
		used[a] = struct{}{}
		used[b] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}

	mid := minPort + (maxPort-minPort)/2
	portA := 0
	for p := minPort; p <= mid; p++ {
		if _, ok := used[p]; !ok {
			portA = p
			break
		}
	}
	if portA == 0 {
		return 0, 0, ErrNoFreePorts
	}

	// Prefer symmetric offset (e.g. 40000 <-> 45000) for easy readability on MikroTik.
	preferredB := (mid + 1) + (portA - minPort)
	if preferredB <= maxPort {
		if _, ok := used[preferredB]; !ok && preferredB != portA {
			return portA, preferredB, nil
		}
	}

	for p := mid + 1; p <= maxPort; p++ {
		if _, ok := used[p]; !ok && p != portA {
			return portA, p, nil
		}
	}
	return 0, 0, ErrNoFreePorts
}

func (s *Store) AddAuditLog(eventType, detail string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := s.db.Exec(`INSERT INTO audit_logs (event_type, detail, created_at) VALUES (?, ?, ?)`,
		eventType, detail, now,
	); err != nil {
		return err
	}
	// Keep latest 500 records.
	_, _ = s.db.Exec(`DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 500)`)
	return nil
}

func (s *Store) ListAuditLogs(limit int) ([]AuditLog, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id, event_type, detail, created_at FROM audit_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AuditLog, 0)
	for rows.Next() {
		var a AuditLog
		if err := rows.Scan(&a.ID, &a.EventType, &a.Detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpsertHealthBuckets atomically merges a batch of anonymous per-side health buckets.
func (s *Store) UpsertHealthBuckets(buckets []HealthBucket) error {
	if len(buckets) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	stmt, err := tx.Prepare(`
		INSERT INTO relay_health_buckets (
			relay_id, side, granularity, bucket_ts,
			samples_total, samples_online,
			rtt_sum_ms, rtt_count, rtt_min_ms, rtt_max_ms,
			jitter_sum_ms, jitter_count,
			rx_data_pkts, lost_pkts, roam_count, rx_bytes, tx_bytes
		)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		WHERE EXISTS (SELECT 1 FROM relays WHERE id = ?)
		ON CONFLICT(relay_id, side, granularity, bucket_ts) DO UPDATE SET
			samples_total = samples_total + excluded.samples_total,
			samples_online = samples_online + excluded.samples_online,
			rtt_sum_ms = rtt_sum_ms + excluded.rtt_sum_ms,
			rtt_count = rtt_count + excluded.rtt_count,
			rtt_min_ms = CASE
				WHEN rtt_count = 0 OR rtt_min_ms < 0 THEN excluded.rtt_min_ms
				WHEN excluded.rtt_count = 0 OR excluded.rtt_min_ms < 0 THEN rtt_min_ms
				ELSE MIN(rtt_min_ms, excluded.rtt_min_ms)
			END,
			rtt_max_ms = CASE
				WHEN rtt_count = 0 OR rtt_max_ms < 0 THEN excluded.rtt_max_ms
				WHEN excluded.rtt_count = 0 OR excluded.rtt_max_ms < 0 THEN rtt_max_ms
				ELSE MAX(rtt_max_ms, excluded.rtt_max_ms)
			END,
			jitter_sum_ms = jitter_sum_ms + excluded.jitter_sum_ms,
			jitter_count = jitter_count + excluded.jitter_count,
			rx_data_pkts = rx_data_pkts + excluded.rx_data_pkts,
			lost_pkts = lost_pkts + excluded.lost_pkts,
			roam_count = roam_count + excluded.roam_count,
			rx_bytes = rx_bytes + excluded.rx_bytes,
			tx_bytes = tx_bytes + excluded.tx_bytes
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, b := range buckets {
		gran := b.Granularity
		if gran <= 0 {
			gran = 60
		}
		if _, err = stmt.Exec(
			b.RelayID, b.Side, gran, b.BucketTS,
			b.SamplesTotal, b.SamplesOnline,
			b.RttSumMs, b.RttCount, b.RttMinMs, b.RttMaxMs,
			b.JitterSumMs, b.JitterCount,
			b.RxDataPkts, b.LostPkts, b.RoamCount, b.RxBytes, b.TxBytes,
			b.RelayID,
		); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// RecordOutageStart idempotently records an ongoing outage on (relayID, side).
func (s *Store) RecordOutageStart(relayID, side string, startedAt int64) error {
	_, err := s.db.Exec(`
		INSERT INTO relay_outages (relay_id, side, started_at, ended_at, duration_sec)
		SELECT ?, ?, ?, 0, 0
		WHERE EXISTS (SELECT 1 FROM relays WHERE id = ?)
		  AND NOT EXISTS (
			SELECT 1 FROM relay_outages WHERE relay_id = ? AND side = ? AND ended_at = 0
		  )`,
		relayID, side, startedAt, relayID, relayID, side,
	)
	return err
}

// ResolveOpenOutage closes any ongoing outage on (relayID, side) at endedAt.
func (s *Store) ResolveOpenOutage(relayID, side string, endedAt int64) error {
	_, err := s.db.Exec(`
		UPDATE relay_outages
		SET ended_at = ?,
		    duration_sec = CASE WHEN ? > started_at THEN (? - started_at) ELSE 1 END
		WHERE relay_id = ? AND side = ? AND ended_at = 0`,
		endedAt, endedAt, endedAt, relayID, side,
	)
	return err
}

// ListOpenOutages returns a map of "relayID:side" -> startedAt for all ongoing outages.
func (s *Store) ListOpenOutages() (map[string]int64, error) {
	rows, err := s.db.Query(`SELECT relay_id, side, started_at FROM relay_outages WHERE ended_at = 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]int64)
	for rows.Next() {
		var relayID, side string
		var startedAt int64
		if err := rows.Scan(&relayID, &side, &startedAt); err != nil {
			return nil, err
		}
		out[relayID+":"+side] = startedAt
	}
	return out, rows.Err()
}

// ListSeenRelaySides returns a map of "relayID:side" -> true for sides previously observed online.
func (s *Store) ListSeenRelaySides() (map[string]bool, error) {
	rows, err := s.db.Query(`
		SELECT DISTINCT relay_id, side
		FROM relay_health_buckets
		WHERE samples_online > 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]bool)
	for rows.Next() {
		var relayID, side string
		if err := rows.Scan(&relayID, &side); err != nil {
			return nil, err
		}
		out[relayID+":"+side] = true
	}
	return out, rows.Err()
}

// QueryAggregatedHealthBuckets aggregates stored health buckets into stepSec intervals since sinceTs.
func (s *Store) QueryAggregatedHealthBuckets(sinceTs, stepSec int64, relayID string) ([]HealthBucket, error) {
	if stepSec <= 0 {
		stepSec = 60
	}

	query := `
		SELECT
			relay_id,
			side,
			(bucket_ts / ?) * ? AS slot_ts,
			SUM(samples_total),
			SUM(samples_online),
			SUM(rtt_sum_ms),
			SUM(rtt_count),
			COALESCE(MIN(CASE WHEN rtt_count > 0 AND rtt_min_ms >= 0 THEN rtt_min_ms END), -1),
			COALESCE(MAX(CASE WHEN rtt_count > 0 AND rtt_max_ms >= 0 THEN rtt_max_ms END), -1),
			SUM(jitter_sum_ms),
			SUM(jitter_count),
			SUM(rx_data_pkts),
			SUM(lost_pkts),
			SUM(roam_count),
			SUM(rx_bytes),
			SUM(tx_bytes)
		FROM relay_health_buckets
		WHERE bucket_ts >= ?`

	args := []any{stepSec, stepSec, sinceTs}
	if relayID != "" {
		query += ` AND relay_id = ?`
		args = append(args, relayID)
	}
	query += ` GROUP BY relay_id, side, slot_ts ORDER BY slot_ts ASC`

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]HealthBucket, 0)
	for rows.Next() {
		var b HealthBucket
		if err := rows.Scan(
			&b.RelayID,
			&b.Side,
			&b.BucketTS,
			&b.SamplesTotal,
			&b.SamplesOnline,
			&b.RttSumMs,
			&b.RttCount,
			&b.RttMinMs,
			&b.RttMaxMs,
			&b.JitterSumMs,
			&b.JitterCount,
			&b.RxDataPkts,
			&b.LostPkts,
			&b.RoamCount,
			&b.RxBytes,
			&b.TxBytes,
		); err != nil {
			return nil, err
		}
		b.Granularity = stepSec
		out = append(out, b)
	}
	return out, rows.Err()
}

// QueryOutages returns outage events overlapping [sinceTs, now] (including ongoing outages).
func (s *Store) QueryOutages(sinceTs int64, relayID string, limit int) ([]OutageEvent, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}

	query := `
		SELECT id, relay_id, side, started_at, ended_at, duration_sec
		FROM relay_outages
		WHERE (started_at >= ? OR ended_at = 0 OR ended_at >= ?)`
	args := []any{sinceTs, sinceTs}
	if relayID != "" {
		query += ` AND relay_id = ?`
		args = append(args, relayID)
	}
	query += ` ORDER BY started_at DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]OutageEvent, 0)
	for rows.Next() {
		var ev OutageEvent
		if err := rows.Scan(&ev.ID, &ev.RelayID, &ev.Side, &ev.StartedAt, &ev.EndedAt, &ev.DurationSec); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// RollupAndPruneHealthData atomically rolls up 60s buckets older than rollupBeforeTs into 900s buckets
// and prunes expired buckets (< bucketCutoffTs) and resolved outages (< outageCutoffTs).
func (s *Store) RollupAndPruneHealthData(rollupBeforeTs, bucketCutoffTs, outageCutoffTs int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	alignedRollup := (rollupBeforeTs / 900) * 900
	if _, err = tx.Exec(`
		INSERT INTO relay_health_buckets (
			relay_id, side, granularity, bucket_ts,
			samples_total, samples_online,
			rtt_sum_ms, rtt_count, rtt_min_ms, rtt_max_ms,
			jitter_sum_ms, jitter_count,
			rx_data_pkts, lost_pkts, roam_count, rx_bytes, tx_bytes
		)
		SELECT
			relay_id,
			side,
			900,
			(bucket_ts / 900) * 900 AS slot_ts,
			SUM(samples_total),
			SUM(samples_online),
			SUM(rtt_sum_ms),
			SUM(rtt_count),
			COALESCE(MIN(CASE WHEN rtt_count > 0 AND rtt_min_ms >= 0 THEN rtt_min_ms END), -1),
			COALESCE(MAX(CASE WHEN rtt_count > 0 AND rtt_max_ms >= 0 THEN rtt_max_ms END), -1),
			SUM(jitter_sum_ms),
			SUM(jitter_count),
			SUM(rx_data_pkts),
			SUM(lost_pkts),
			SUM(roam_count),
			SUM(rx_bytes),
			SUM(tx_bytes)
		FROM relay_health_buckets
		WHERE granularity = 60 AND bucket_ts < ?
		GROUP BY relay_id, side, slot_ts
		ON CONFLICT(relay_id, side, granularity, bucket_ts) DO UPDATE SET
			samples_total = samples_total + excluded.samples_total,
			samples_online = samples_online + excluded.samples_online,
			rtt_sum_ms = rtt_sum_ms + excluded.rtt_sum_ms,
			rtt_count = rtt_count + excluded.rtt_count,
			rtt_min_ms = CASE
				WHEN rtt_count = 0 OR rtt_min_ms < 0 THEN excluded.rtt_min_ms
				WHEN excluded.rtt_count = 0 OR excluded.rtt_min_ms < 0 THEN rtt_min_ms
				ELSE MIN(rtt_min_ms, excluded.rtt_min_ms)
			END,
			rtt_max_ms = CASE
				WHEN rtt_count = 0 OR rtt_max_ms < 0 THEN excluded.rtt_max_ms
				WHEN excluded.rtt_count = 0 OR excluded.rtt_max_ms < 0 THEN rtt_max_ms
				ELSE MAX(rtt_max_ms, excluded.rtt_max_ms)
			END,
			jitter_sum_ms = jitter_sum_ms + excluded.jitter_sum_ms,
			jitter_count = jitter_count + excluded.jitter_count,
			rx_data_pkts = rx_data_pkts + excluded.rx_data_pkts,
			lost_pkts = lost_pkts + excluded.lost_pkts,
			roam_count = roam_count + excluded.roam_count,
			rx_bytes = rx_bytes + excluded.rx_bytes,
			tx_bytes = tx_bytes + excluded.tx_bytes`,
		alignedRollup,
	); err != nil {
		return err
	}

	if _, err = tx.Exec(`DELETE FROM relay_health_buckets WHERE granularity = 60 AND bucket_ts < ?`, alignedRollup); err != nil {
		return err
	}

	if _, err = tx.Exec(`DELETE FROM relay_health_buckets WHERE bucket_ts < ?`, bucketCutoffTs); err != nil {
		return err
	}

	if _, err = tx.Exec(`DELETE FROM relay_outages WHERE ended_at > 0 AND ended_at < ?`, outageCutoffTs); err != nil {
		return err
	}

	return tx.Commit()
}

// GetArchitectureMode returns "zero_knowledge" (default) or "vps_hub".
func (s *Store) GetArchitectureMode() (string, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM system_settings WHERE key = 'architecture_mode'`).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "zero_knowledge", nil
	}
	if err != nil {
		return "zero_knowledge", err
	}
	if val == "vps_hub" {
		return "vps_hub", nil
	}
	return "zero_knowledge", nil
}

// SetArchitectureMode persists "zero_knowledge" or "vps_hub".
func (s *Store) SetArchitectureMode(mode string) error {
	if mode != "zero_knowledge" && mode != "vps_hub" {
		return fmt.Errorf("invalid architecture mode %q", mode)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`
		INSERT INTO system_settings (key, value, updated_at)
		VALUES ('architecture_mode', ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		mode, now,
	)
	return err
}

// GetVPSHubState retrieves the persisted VPS WireGuard Hub state if configured.
func (s *Store) GetVPSHubState() (*VPSHubState, error) {
	var st VPSHubState
	var enabledInt int
	err := s.db.QueryRow(`
		SELECT enabled, listen_port, hub_ip, vpn_cidr, private_key_enc, public_key, config_json, updated_at
		FROM vps_hub_state WHERE id = 1`).
		Scan(&enabledInt, &st.ListenPort, &st.HubIP, &st.VPNCidr, &st.PrivateKeyEnc, &st.PublicKey, &st.ConfigJSON, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	st.Enabled = enabledInt != 0
	return &st, nil
}

// SaveVPSHubState upserts the single VPS Hub state row.
func (s *Store) SaveVPSHubState(st VPSHubState) error {
	now := time.Now().UTC().Format(time.RFC3339)
	enabledInt := 0
	if st.Enabled {
		enabledInt = 1
	}
	cfgJSON := st.ConfigJSON
	if strings.TrimSpace(cfgJSON) == "" {
		cfgJSON = "{}"
	}
	_, err := s.db.Exec(`
		INSERT INTO vps_hub_state (id, enabled, listen_port, hub_ip, vpn_cidr, private_key_enc, public_key, config_json, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			listen_port = excluded.listen_port,
			hub_ip = excluded.hub_ip,
			vpn_cidr = excluded.vpn_cidr,
			private_key_enc = excluded.private_key_enc,
			public_key = excluded.public_key,
			config_json = excluded.config_json,
			updated_at = excluded.updated_at`,
		enabledInt, st.ListenPort, st.HubIP, st.VPNCidr, st.PrivateKeyEnc, st.PublicKey, cfgJSON, now,
	)
	return err
}

// ClearVPSHubState wipes all VPS Hub keys, peer configs, and recorded IP/port flows
// when returning to zero_knowledge mode.
func (s *Store) ClearVPSHubState() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err = tx.Exec(`DELETE FROM vps_hub_state`); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM hub_traffic_flows`); err != nil {
		return err
	}
	return tx.Commit()
}

// UpsertHubFlows atomically merges a batch of hourly IP/port flow buckets into SQLite.
func (s *Store) UpsertHubFlows(records []HubFlowRecord) error {
	if len(records) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	stmt, err := tx.Prepare(`
		INSERT INTO hub_traffic_flows (
			bucket_ts, src_ip, dst_ip, proto, dst_port, blocked,
			tx_bytes, rx_bytes, tx_packets, rx_packets, first_seen, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(bucket_ts, src_ip, dst_ip, proto, dst_port, blocked) DO UPDATE SET
			tx_bytes = tx_bytes + excluded.tx_bytes,
			rx_bytes = rx_bytes + excluded.rx_bytes,
			tx_packets = tx_packets + excluded.tx_packets,
			rx_packets = rx_packets + excluded.rx_packets,
			first_seen = MIN(first_seen, excluded.first_seen),
			last_seen = MAX(last_seen, excluded.last_seen)
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, r := range records {
		blockedInt := 0
		if r.Blocked {
			blockedInt = 1
		}
		if _, err = stmt.Exec(
			r.BucketTS, r.SrcIP, r.DstIP, r.Proto, r.DstPort, blockedInt,
			r.TxBytes, r.RxBytes, r.TxPackets, r.RxPackets, r.FirstSeen, r.LastSeen,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// QueryHubFlows aggregates stored hourly flow buckets since sinceTs with optional filters.
func (s *Store) QueryHubFlows(sinceTs int64, f HubFlowFilter) ([]HubFlowRecord, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}

	query := `
		SELECT
			src_ip, dst_ip, proto, dst_port, blocked,
			SUM(tx_bytes), SUM(rx_bytes), SUM(tx_packets), SUM(rx_packets),
			MIN(first_seen), MAX(last_seen)
		FROM hub_traffic_flows
		WHERE bucket_ts >= ?`
	args := []any{sinceTs}

	if src := strings.TrimSpace(f.SrcIP); src != "" {
		query += ` AND src_ip = ?`
		args = append(args, src)
	}
	if dst := strings.TrimSpace(f.DstIP); dst != "" {
		query += ` AND dst_ip = ?`
		args = append(args, dst)
	}
	if f.DstPort > 0 {
		query += ` AND dst_port = ?`
		args = append(args, f.DstPort)
	}
	if f.Proto > 0 {
		query += ` AND proto = ?`
		args = append(args, f.Proto)
	}
	switch strings.ToLower(strings.TrimSpace(f.BlockedFilter)) {
	case "allowed":
		query += ` AND blocked = 0`
	case "blocked":
		query += ` AND blocked = 1`
	}

	query += `
		GROUP BY src_ip, dst_ip, proto, dst_port, blocked
		ORDER BY (SUM(tx_bytes) + SUM(rx_bytes)) DESC, MAX(last_seen) DESC
		LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]HubFlowRecord, 0)
	for rows.Next() {
		var r HubFlowRecord
		var blockedInt int
		if err := rows.Scan(
			&r.SrcIP, &r.DstIP, &r.Proto, &r.DstPort, &blockedInt,
			&r.TxBytes, &r.RxBytes, &r.TxPackets, &r.RxPackets,
			&r.FirstSeen, &r.LastSeen,
		); err != nil {
			return nil, err
		}
		r.Blocked = blockedInt != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// PruneHubFlows removes hourly flow buckets older than cutoffTs.
func (s *Store) PruneHubFlows(cutoffTs int64) error {
	_, err := s.db.Exec(`DELETE FROM hub_traffic_flows WHERE bucket_ts < ?`, cutoffTs)
	return err
}

// CreateSession inserts a persistent hashed admin session record.
func (s *Store) CreateSession(rec SessionRecord) error {
	_, err := s.db.Exec(`
		INSERT INTO admin_sessions (token_hash, username, created_at, last_seen, expires_at, idle_ttl_sec)
		VALUES (?, ?, ?, ?, ?, ?)`,
		rec.TokenHash, rec.Username, rec.CreatedAt, rec.LastSeen, rec.ExpiresAt, rec.IdleTTLSec,
	)
	return err
}

// GetSession loads a persistent hashed admin session record by its SHA-256 token hash.
func (s *Store) GetSession(tokenHash string) (*SessionRecord, error) {
	var rec SessionRecord
	err := s.db.QueryRow(`
		SELECT token_hash, username, created_at, last_seen, expires_at, idle_ttl_sec
		FROM admin_sessions WHERE token_hash = ?`,
		tokenHash,
	).Scan(&rec.TokenHash, &rec.Username, &rec.CreatedAt, &rec.LastSeen, &rec.ExpiresAt, &rec.IdleTTLSec)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// TouchSession updates the last_seen timestamp for an active session.
func (s *Store) TouchSession(tokenHash string, lastSeen int64) error {
	_, err := s.db.Exec(`UPDATE admin_sessions SET last_seen = ? WHERE token_hash = ?`, lastSeen, tokenHash)
	return err
}

// UpdateSessionsIdleTTL updates idle_ttl_sec across all existing persistent sessions.
func (s *Store) UpdateSessionsIdleTTL(idleTTLSec int64) error {
	_, err := s.db.Exec(`UPDATE admin_sessions SET idle_ttl_sec = ?`, idleTTLSec)
	return err
}

// DeleteSession removes a single session record.
func (s *Store) DeleteSession(tokenHash string) error {
	_, err := s.db.Exec(`DELETE FROM admin_sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// DeleteSessionsExcept revokes every session except keepTokenHash.
func (s *Store) DeleteSessionsExcept(keepTokenHash string) error {
	_, err := s.db.Exec(`DELETE FROM admin_sessions WHERE token_hash <> ?`, keepTokenHash)
	return err
}

// DeleteAllSessions removes every persistent admin session.
func (s *Store) DeleteAllSessions() error {
	_, err := s.db.Exec(`DELETE FROM admin_sessions`)
	return err
}

// PruneExpiredSessions removes sessions past their absolute expiry or idle TTL.
func (s *Store) PruneExpiredSessions(nowUnix int64) error {
	_, err := s.db.Exec(`
		DELETE FROM admin_sessions
		WHERE expires_at <= ? OR (idle_ttl_sec > 0 AND (? - last_seen) > idle_ttl_sec)`,
		nowUnix, nowUnix,
	)
	return err
}

// CountActiveSessions returns the count of non-expired admin sessions at nowUnix.
func (s *Store) CountActiveSessions(nowUnix int64) (int, error) {
	var count int
	err := s.db.QueryRow(`
		SELECT COUNT(1) FROM admin_sessions
		WHERE expires_at > ? AND (idle_ttl_sec <= 0 OR (? - last_seen) <= idle_ttl_sec)`,
		nowUnix, nowUnix,
	).Scan(&count)
	return count, err
}

// GetSessionPolicy reads the persisted session policy from system_settings, applying safe defaults & bounds.
func (s *Store) GetSessionPolicy() (SessionPolicy, error) {
	def := SessionPolicy{
		DefaultMaxTTLSec: DefaultSessionMaxTTLSec,
		IdleTTLSec:       0,
	}
	var raw string
	err := s.db.QueryRow(`SELECT value FROM system_settings WHERE key = 'session_policy'`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return def, nil
	}
	if err != nil {
		return def, err
	}
	var p SessionPolicy
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return def, nil
	}
	if p.DefaultMaxTTLSec < MinSessionMaxTTLSec || p.DefaultMaxTTLSec > MaxSessionMaxTTLSec {
		p.DefaultMaxTTLSec = DefaultSessionMaxTTLSec
	}
	if p.IdleTTLSec < 0 || (p.IdleTTLSec > 0 && (p.IdleTTLSec < MinSessionIdleTTLSec || p.IdleTTLSec > MaxSessionMaxTTLSec)) {
		p.IdleTTLSec = 0
	}
	return p, nil
}

// SetSessionPolicy validates and persists the admin login session TTL policy.
func (s *Store) SetSessionPolicy(p SessionPolicy) error {
	if p.DefaultMaxTTLSec < MinSessionMaxTTLSec || p.DefaultMaxTTLSec > MaxSessionMaxTTLSec {
		return fmt.Errorf("defaultMaxTtlSec must be between %d and %d", MinSessionMaxTTLSec, MaxSessionMaxTTLSec)
	}
	if p.IdleTTLSec != 0 && (p.IdleTTLSec < MinSessionIdleTTLSec || p.IdleTTLSec > MaxSessionMaxTTLSec) {
		return fmt.Errorf("idleTtlSec must be 0 or between %d and %d", MinSessionIdleTTLSec, MaxSessionMaxTTLSec)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = s.db.Exec(`
		INSERT INTO system_settings (key, value, updated_at)
		VALUES ('session_policy', ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		string(raw), now,
	)
	return err
}
