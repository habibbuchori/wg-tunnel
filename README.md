# WG-Panel — Zero-Knowledge Blind UDP Relay & Userspace Hub WireGuard Panel

Web panel manajemen VPN private bergaya NetBird untuk dijalankan di **VPS Publik** (cukup 1 vCPU & **512 MB RAM**), menggunakan **WireGuard** untuk menghubungkan **MikroTik Pusat ↔ MikroTik Cabang**, **Server Pusat ↔ Client (HP/Laptop)**, hingga **Multi-Hub (mis. Kantor + Rumah)** dalam 1 container.

Seluruh konfigurasi jaringan, daftar node, subnet LAN, kredensial MikroTik API, dan kunci WireGuard disimpan di **Client-Side E2EE Vault (PBKDF2-SHA256 600.000 iterasi + AES-256-GCM)**.

---

## Ringkasan Fitur Utama

- **Dua Pilihan Mode Arsitektur (Bisa Dipilih saat Setup & Diganti di Pengaturan):**
  - **Zero-Knowledge Blind UDP Relay (Default — Rekomendasi Keamanan):** `0` kunci WireGuard di VPS, enkripsi penuh E2EE (`Pusat ↔ Cabang/User`), aman walau VPS disusupi hingga akses `root`.
  - **VPS Hub WireGuard (Userspace Pure-Go — Paling Praktis):** MikroTik Pusat cukup **1 peer saja ke VPS Hub**; tambah/hapus user & ubah ACL grup otomatis aktif di VPS tanpa menyentuh MikroTik Pusat lagi. Berjalan 100% di userspace (`wireguard-go`) + L3 IPv4 Stateful ACL Router — **tanpa root, tanpa `CAP_NET_ADMIN`, tanpa `/dev/net/tun`**.
- **1-Klik Auto-Push ke MikroTik RouterOS v7 (via `wg-panel local-ui`):**
  - Tetap 100% Zero-Knowledge — PC Admin terhubung langsung ke REST API MikroTik (`/rest/...`) dari loopback `127.0.0.1`, bukan dari VPS.
  - Sinkronisasi idempotent interface WG, IP tunnel, peers (tambah/update/hapus opsional), static route, serta Firewall ACL & Auto-NAT.
- **Grup Tunnel (Gateway Access) ala NetBird + Auto Firewall ACL & NAT:**
  - Atur izin akses lokal Pusat & Cabang per grup (Hanya Gateway, Whitelist IP/Subnet spesifik seperti `192.168.0.111`, atau Seluruh LAN Pusat).
  - Generator script RouterOS v7 **Idempotent** (aman di-paste ulang berkali-kali), **Self-Healing Firewall ACL (`WGP-ACL:<iface>`)** (urutan `accept` selalu di atas `drop`), dan **Auto-NAT Masquerade**.
  - **Multi-Hub / Multi-Group dalam 1 Container** (mis. `mikrotik-pusat` untuk Kantor & Cabang + `mikrotik-rumah` untuk akses jaringan rumah) dengan filter gateway & deteksi bentrok `AllowedIPs` otomatis.
- **Monitoring Koneksi per Node 24/7 & Dashboard Live (Zero-Knowledge):**
  - Mengukur **RTT per sisi (`Node ↔ VPS`)**, **Jitter**, **Packet Loss uplink & out-of-order**, **Roam / Ganti IP**, **Uptime %**, dan **Skor Kualitas (0–100)**.
  - **Ranking Node Paling Sering Down**, mini timeline bar sejajar antar node (`1 Jam`, `6 Jam`, `24 Jam`, `7 Hari`), grafik tren interaktif, dan **Riwayat Kejadian Down** hingga 30 hari di SQLite (bucket 1 menit untuk 24 jam + auto-rollup 15 menit hingga 7 hari).
  - Peta topologi SVG dengan **animasi aliran trafik real-time** (`A→B` / `B→A`), grafik throughput 60 detik, catatan byte tercatat, dan tombol **Uji Koneksi (Probe)** live.
- **Hardening Keamanan Panel:**
  - **Anti-Localhost Guard (`WGP_BLOCK_LOCALHOST=true`)** — menolak akses dari lokal VPS (`127.0.0.1`/`::1`) dengan `403 Forbidden`.
  - **Argon2id + 2FA TOTP wajib** (anti-replay + 8 single-use recovery codes), **Stealth Secret Path (`WGP_SECRET_PATH`)**, **IP Allowlist (`WGP_IP_ALLOWLIST`)**, **TLS 1.3**, **mTLS (`WGP_MTLS_CA_CERT`)**, dan **Local Offline UI (`wg-panel local-ui`)** dengan **SHA-256 Certificate Pinning**.

---

## Perbandingan 2 Mode Arsitektur

| Aspek | Mode 1: Zero-Knowledge Blind Relay *(Default)* | Mode 2: VPS Hub WireGuard *(Userspace)* |
|---|---|---|
| **Kunci WireGuard di VPS** | **0 kunci** (hanya meneruskan paket UDP terenkripsi) | VPS menyimpan kunci Hub (dienkripsi dengan `WGP_SERVER_KEY` jika diset) |
| **Jika VPS Disusupi (`root`)** | **Trafik & LAN kantor tetap aman** (E2EE penuh, tidak bisa didekripsi/dimasuki dari VPS) | Penyerang dapat melihat trafik atau mengakses target LAN yang dibuka ke VPS |
| **Jumlah Peer di MikroTik Pusat** | 1 peer per Cabang/User (dipermudah **1-Klik Push API via `local-ui`** atau 1x paste script Sync) | **Cukup 1 peer saja (VPS Hub)** — tambah/hapus ratusan user tanpa sentuh MikroTik lagi |
| **IP Publik MikroTik Pusat / Cabang** | **Tidak perlu** (semua di balik NAT/CGNAT, outbound ke VPS) | **Tidak perlu** (semua di balik NAT/CGNAT, outbound ke VPS) |
| **Enforcement Firewall ACL** | Otomatis di MikroTik Pusat (`WGP-ACL:<iface>`) | Otomatis di VPS Hub (L3 IPv4 Stateful ACL Router) + NAT di MikroTik Pusat |
| **Kebutuhan Hak Akses Container** | Non-root, `read_only: true`, `cap_drop: ALL` | Non-root, `read_only: true`, `cap_drop: ALL` (100% userspace `wireguard-go`) |

### Diagram Mode Zero-Knowledge Blind Relay
```
┌─────────────────────────┐          Encrypted WireGuard UDP           ┌─────────────────────────┐
│  MikroTik / Server      │ ───────► [ VPS Publik: UDP 40000 ]         │  MikroTik Cabang /      │
│  Pusat (di balik NAT)   │ ◄───────      Blind UDP Relay     ◄─────── │  Client PC/HP (CGNAT)   │
│  [Pegang WG PrivKey]    │          [ VPS Publik: UDP 45000 ] ───────►│  [Pegang WG PrivKey]    │
└─────────────────────────┘                                            └─────────────────────────┘
                                                │
                                  VPS TIDAK menjalankan wg0!
                                  VPS TIDAK punya kunci WG!
                                  SQLite HANYA berisi ciphertext AES-256-GCM
                                  & statistik anonim per relay_id
```

### Diagram Mode VPS Hub WireGuard (Userspace)
```
┌─────────────────────────┐     WG Peer (1x saja)     ┌─────────────────────────────┐     WG Peer     ┌──────────────────┐
│  MikroTik Pusat         │ ◄═══════════════════════► │  VPS Publik: UDP 40000      │ ◄═════════════► │  HP / Laptop /   │
│  (10.100.0.1 + LAN)     │                           │  wireguard-go + L3 ACL Hub  │                 │  MikroTik Cabang │
└─────────────────────────┘                           └─────────────────────────────┘                 └──────────────────┘
```

---

## Model Keamanan Panel & Local Offline UI

1. **Zero-Knowledge Control Plane:**
   - Seluruh topologi VPN (nama node, IP tunnel, subnet LAN, kunci WireGuard, PSK, Grup Tunnel, dan kredensial MikroTik API) dienkripsi **100% di browser** dengan **PBKDF2-HMAC-SHA256 (600.000 iterasi) + AES-256-GCM** menggunakan **Master Passphrase** yang tidak pernah dikirim ke VPS.
   - Database SQLite (`wg-panel.db`) pada mode Zero-Knowledge hanya menyimpan `vault_blob` (ciphertext), `relays` (pasangan port anonim), `relay_health_buckets` & `relay_outages` (statistik anonim per `relay_id` + sisi `A`/`B` tanpa IP peer/nama node), `admin_config` (Argon2id + TOTP), dan `audit_logs` minimal.
2. **Local Offline UI (`wg-panel local-ui`) — Anti-Tampering Frontend + Auto-Push MikroTik:**
   - Jalankan binary `wg-panel` di PC/laptop admin (Windows/Linux/macOS):
     ```bash
     wg-panel local-ui \
       --remote https://<IP_PUBLIC_VPS>:8443/<SECRET_PATH> \
       --pin-sha256 <SHA256_FINGERPRINT_CERT_VPS>
     ```
   - Browser membuka `http://127.0.0.1:8787`:
     - Seluruh HTML/JS dimuat dari binary lokal terverifikasi (bisa dipasangkan dengan `WGP_API_ONLY=true` di VPS).
     - Koneksi API ke VPS dilindungi TLS 1.3 + **SHA-256 Certificate Pinning**.
     - Membuka fitur **1-Klik Auto-Push ke MikroTik RouterOS v7** (`/local-api/mikrotik/test` & `/local-api/mikrotik/sync` hanya aktif di loopback `127.0.0.1` dengan validasi `Origin` anti-CSRF).

---

## Cara Build, GitHub Releases & Deployment ke VPS Publik

### 1. Download Binary Siap Pakai (GitHub Releases — Otomatis)
Binary resmi untuk **Windows (`amd64`/`arm64`), macOS (`amd64`/`arm64`), dan Linux (`amd64`/`arm64`)** beserta file verifikasi `SHA256SUMS.txt` di-build otomatis oleh GitHub Actions ([.github/workflows/release.yml](.github/workflows/release.yml)) dan tersedia di halaman **GitHub Releases**:
- Unduh dari: `https://github.com/habibbuchori/wg-tunnel/releases/latest`
- Cara membuat release baru secara otomatis:
  ```bash
  git tag v1.1.0
  git push origin v1.1.0
  ```
  *(Atau jalankan manual lewat tab **Actions → Release Binaries → Run workflow** di GitHub.)*

### 2. Build Binary Lokal (Windows + Linux amd64/arm64)
Di komputer lokal (Windows PowerShell):
```powershell
.\build.ps1
```
Script ini otomatis menjalankan `vitest`, `tsc -b && vite build`, `go vet`, `go test ./...`, lalu menghasilkan binary statis di folder `bin/`:
- `bin\wg-panel-windows-amd64.exe` (untuk menjalankan `local-ui` di PC Admin Windows)
- `bin\wg-panel-linux-amd64` (untuk VPS Linux x86_64)
- `bin\wg-panel-linux-arm64` (untuk VPS Linux ARM64)

### 3. Deploy dengan Docker / Podman Compose (Siap untuk VPS 512 MB RAM)
Dockerfile sudah menggunakan FQIN (`docker.io/library/...`) yang kompatibel dengan Podman serta `GOGC=50 GOMEMLIMIT=384MiB go build -p 1` agar stabil saat build di VPS RAM 512 MB.

1. Salin `.env.example` menjadi `.env`, lalu sesuaikan (disarankan mengisi `WGP_SECRET_PATH` dan `WGP_SERVER_KEY` 64-hex):
   ```bash
   cp .env.example .env
   nano .env
   ```
2. Jalankan container:
   ```bash
   docker compose up -d --build
   docker compose logs -f wg-panel
   ```
3. Catat **TLS SHA-256 Pin** dari log startup.
4. Pastikan firewall VPS (UFW / firewall provider VPS) membuka TCP `8443` (HTTPS panel) dan UDP `40000-49999` (rentang relay / port VPS Hub).

### 4. Update Versi Terbaru di VPS
```bash
cd ~/wg-tunnel && git pull && docker compose up -d --build
```
Migrasi skema SQLite berjalan otomatis saat startup tanpa menghapus Vault maupun tunnel yang sudah ada.

### 5. Deploy dengan Systemd (Alternatif Non-Container)
Upload `bin/wg-panel-linux-amd64`, `deploy/wg-panel.service`, dan `deploy/install-vps.sh` ke VPS, lalu jalankan:
```bash
sudo bash deploy/install-vps.sh ./wg-panel-linux-amd64
journalctl -u wg-panel -n 30 --no-pager
```

---

## Panduan Penggunaan Cepat

1. **Setup Awal (4 Langkah):**
   - Buka `https://<IP_PUBLIC_VPS>:8443/<WGP_SECRET_PATH>` (atau via `local-ui`).
   - Buat akun Admin + scan QR **2FA TOTP**.
   - Di Langkah 3, pilih **Mode Arsitektur** (`Zero-Knowledge Relay` atau `VPS Hub WireGuard`), buat **Master Passphrase Vault**, dan isi **IP Publik / Domain VPS** serta **Subnet VPN** (mis. `10.100.0.0/24`).
   - Simpan **8 Recovery Codes 2FA**.
2. **Tambah Node Pusat (Hub / Gateway):**
   - Di menu **Nodes**, tambah Node Role **Hub / Pusat** (MikroTik RouterOS v7 atau Linux Server), isi subnet LAN lokal (mis. `192.168.0.0/23`). Anda bisa menambah lebih dari 1 Hub dalam 1 VPS (mis. `mikrotik-pusat` & `mikrotik-rumah`).
   - *(Opsional untuk Opsi 1 Auto-Push)*: isi bagian **Koneksi MikroTik REST API** (`http://192.168.0.1` atau `https://10.100.0.1`, username, password) — tersimpan terenkripsi E2EE di Vault.
3. **Buat Grup Tunnel (Gateway Access):**
   - Di menu **Grup Tunnel**, buat grup (tersedia template cepat untuk *End-User Whitelist IP Pusat* dan *MikroTik Cabang Site-to-Site*).
   - Tentukan akses lokal yang diizinkan (mis. hanya `192.168.0.111` untuk server ERP, atau seluruh LAN kantor), aktifkan **Strict Firewall ACL** & **Auto-NAT LAN**.
4. **Tambah Cabang / Client (1 Langkah):**
   - Di menu **Nodes → Tambah Node**, pilih Role **Client** atau **Cabang**, aktifkan **Langsung hubungkan ke Pusat**, lalu pilih **Grup Tunnel** → tunnel & config/QR kedua sisi langsung siap.
5. **Terapkan ke MikroTik & Client:**
   - **Cara 1 (1-Klik Push API — via `local-ui`):** Pastikan di MikroTik `IP → Services → www` (atau `www-ssl`) aktif, lalu klik **Push** pada Node MikroTik atau **Push API** pada Grup Tunnel → **Tes Koneksi** → **Push Sekarang**.
   - **Cara 2 (Copy Script Idempotent):** Klik **Config** / **Sync Script**, copy `.rsc`, lalu paste ke Terminal MikroTik (aman di-paste ulang tanpa error duplikat).
   - **Client HP/PC:** Scan **QR Code** langsung dari aplikasi WireGuard atau download file `.conf`.
   - *(Pada mode **VPS Hub**, cukup pasang config 1-peer di MikroTik Pusat 1 kali di awal; penambahan user/cabang berikutnya otomatis tersinkron ke VPS Hub.)*
6. **Pantau Kualitas Koneksi & Node yang Sering Down:**
   - Buka menu **Monitoring** untuk melihat **Skor Kualitas**, **Uptime & Timeline Bar**, **Latensi (RTT) & Jitter ke VPS**, **Packet Loss uplink**, **Roam IP**, ranking **Node Paling Sering Down**, serta **Riwayat Kejadian Down** (`1 Jam`, `6 Jam`, `24 Jam`, `7 Hari`).
   - Gunakan tombol **Cek (Probe)** di Dashboard, Monitoring, Nodes, atau Tunnels untuk diagnosa live handshake E2EE dan deteksi mismatch key/firewall.
7. **Backup & Disaster Recovery (`.wgpvault`):**
   - Export backup terenkripsi `.wgpvault` dari menu **Pengaturan**. Saat pindah ke VPS baru, import `.wgpvault` untuk memulihkan seluruh konfigurasi dan pasangan port relay secara otomatis.
