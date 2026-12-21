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
