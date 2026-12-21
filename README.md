# WG-Panel — Zero-Knowledge Blind UDP Relay WireGuard Panel

Web panel manajemen VPN private bergaya NetBird untuk dijalankan di **VPS Publik**, menggunakan **WireGuard** untuk menghubungkan **MikroTik Pusat ↔ MikroTik Cabang** maupun **Server Pusat ↔ Client masing-masing**, di mana yang dimanfaatkan dari VPS **hanya IP Publiknya saja**.

---

## Arsitektur & Model Keamanan (Threat Model)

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
```

### Apa yang Terlindungi Jika VPS Publik Disusupi (Bahkan Hingga Akses `root`)?

1. **Trafik & Jaringan VPN Tidak Bisa Terlihat (Zero-Knowledge Data Plane)**
   - VPS **tidak menjalankan interface WireGuard (`wg0`)** dan **tidak memegang Private Key, Public Key, maupun Preshared Key** milik node mana pun.
   - VPS hanya menjalankan **Blind UDP Relay** yang meneruskan byte UDP terenkripsi WireGuard secara langsung antar pasangan port `(port_a ↔ port_b)`.
   - Penyerang dengan akses `root` yang menjalankan `wg show` di VPS tidak menemukan apa pun; `tcpdump` hanya menampilkan paket UDP WireGuard terenkripsi E2EE (Noise_IKpsk2 + PSK) yang tidak dapat didekripsi oleh VPS.
   - Relay memvalidasi framing WireGuard (Type 1/2/3/4) dan menggunakan **Cryptographically-Verified Roaming** sehingga penyerang off-path tidak dapat membajak endpoint dengan spoof UDP.
   - IP publik peer hanya hidup di RAM sementara (tidak pernah ditulis ke SQLite atau log).

2. **Database & Panel Tidak Bisa Dibuka dari Lokal VPS (Zero-Knowledge Control Plane)**
   - Seluruh data sensitif (nama cabang, IP tunnel, subnet LAN `192.168.x.x`, keypair WireGuard, PSK, kebijakan routing) dienkripsi **100% di sisi browser** dengan **PBKDF2-HMAC-SHA256 (600.000 iterasi) + AES-256-GCM** menggunakan **Master Passphrase** yang **tidak pernah dikirim ke VPS**.
   - File SQLite (`wg-panel.db`) di VPS hanya menyimpan:
     - `vault_blob`: ciphertext AES-256-GCM.
     - `relays`: pasangan port anonim `(uuid, port_a, port_b, enabled)` tanpa nama, tanpa IP LAN, tanpa kunci.
     - `admin_config`: hash password **Argon2id**, secret TOTP 2FA, dan hash recovery code.
   - **Anti-Localhost Guard (`WGP_BLOCK_LOCALHOST=true`)**: Menolak koneksi dari `127.0.0.1`/`::1` dengan `403 Forbidden` (dan mengabaikan header spoof `X-Forwarded-For` kecuali `WGP_TRUST_PROXY=true`).
   - Mendukung **IP Allowlist (`WGP_IP_ALLOWLIST`)**, **Stealth Secret Path (`WGP_SECRET_PATH`)**, **TLS 1.3**, **mTLS Client Certificate (`WGP_MTLS_CA_CERT`)**, dan **2FA TOTP wajib + anti-replay**.

3. **Proteksi Anti-Tampering Frontend: Mode Local Offline UI (`wg-panel local-ui`)**
   - Batasan teknis umum aplikasi web: jika penyerang mendapatkan `root` aktif di VPS dan admin tetap membuka HTML/JS langsung dari VPS, penyerang bisa memodifikasi HTML/JS di VPS untuk mencuri Master Passphrase pada login berikutnya.
   - **Solusi bawaan WG-Panel**: Aktifkan `WGP_API_ONLY=true` di VPS (VPS tidak lagi menyajikan HTML/JS sama sekali), lalu jalankan binary `wg-panel` yang sama di **laptop/PC admin sendiri**:
     ```bash
     wg-panel local-ui \
       --remote https://<IP_PUBLIC_VPS>:8443/<SECRET_PATH> \
       --pin-sha256 <SHA256_FINGERPRINT_CERT_VPS>
     ```
   - Browser admin mengakses `http://127.0.0.1:8787` yang 100% memuat UI dari binary lokal terverifikasi, dan hanya mengirim ciphertext + API call ke VPS melalui TLS 1.3 dengan **SHA-256 Certificate Pinning**.

---

## Cara Build & Deployment ke VPS Publik

### 1. Build Binary (Windows + Linux amd64/arm64)
Di komputer lokal (Windows):
```powershell
.\build.ps1
```
Hasil binary akan berada di folder `bin/`:
- `bin\wg-panel-linux-amd64` (untuk VPS Linux x86_64)
- `bin\wg-panel-linux-arm64` (untuk VPS ARM seperti Oracle Cloud / AWS Graviton)
- `bin\wg-panel-windows-amd64.exe` (untuk menjalankan `local-ui` di Windows admin)

### 2. Deploy di VPS Linux (Systemd — Rekomendasi)
Upload `bin/wg-panel-linux-amd64`, `deploy/wg-panel.service`, dan `deploy/install-vps.sh` ke VPS, lalu jalankan:
```bash
sudo bash deploy/install-vps.sh ./wg-panel-linux-amd64
journalctl -u wg-panel -n 30 --no-pager
```
Catat **Secret Path** dan **TLS SHA-256 Pin** yang muncul di log.

### 3. Deploy dengan Docker Compose
Salin `.env.example` menjadi `.env`, sesuaikan konfigurasi (terutama `WGP_SECRET_PATH`, `WGP_IP_ALLOWLIST`, `WGP_API_ONLY`), lalu:
```bash
docker compose up -d --build
docker compose logs wg-panel
```

---

## Alur Penggunaan MikroTik Pusat ↔ Cabang & Server Pusat ↔ Client

1. **Inisialisasi Panel**: Buka panel via HTTPS (atau `wg-panel local-ui`), buat akun Admin + scan QR 2FA TOTP + buat **Master Passphrase Vault** + isi **IP Publik / Domain VPS**.
2. **Tambah Node Pusat**: Di menu **Nodes**, tambah node dengan Role **Hub / Pusat** (MikroTik RouterOS v7 atau Linux Server), masukkan subnet LAN Pusat (mis. `192.168.1.0/24`), lalu biarkan browser men-generate keypair Curve25519 lokal.
3. **Tambah Node Cabang / Client**:
   - Untuk **MikroTik Cabang**: Role `Cabang`, Platform `MikroTik RouterOS v7`, masukkan subnet LAN cabang (mis. `192.168.10.0/24`).
   - Untuk **Client (PC/HP)**: Role `Client`, Platform `WireGuard Client`.
4. **Buat Tunnel Blind Relay**: Di menu **Tunnels & Blind Relay**, hubungkan `Pusat ↔ Cabang` atau `Pusat ↔ Client`. VPS otomatis membuka pasangan port UDP (mis. `40000 ↔ 45000`) dan browser men-generate **PresharedKey (PSK)** unik.
5. **Export Konfigurasi (100% Lokal di Browser)**:
   - Klik tombol **Config** pada MikroTik Pusat → copy/download script `.rsc` RouterOS v7 (atau tab **MikroTik Tambah 1 Peer** saat menambah cabang baru).
   - Klik tombol **Config** pada MikroTik Cabang → paste script `.rsc` ke terminal MikroTik Cabang.
   - Klik tombol **Config** pada Client → download `.conf` atau scan **QR Code** langsung dari aplikasi WireGuard Android/iOS!
6. **Disaster Recovery / Pindah VPS**:
   - Export backup `.wgpvault` (sudah terenkripsi AES-256-GCM) dari menu **Pengaturan & Keamanan**.
   - Jika VPS bermasalah atau dicurigai disusupi, install ulang di VPS baru, import `.wgpvault` → seluruh pasangan port UDP relay akan otomatis dipulihkan! Jika endpoint MikroTik menggunakan domain (mis. `relay.kantor.id`), cukup arahkan DNS A-record ke IP VPS baru tanpa perlu konfigurasi ulang MikroTik.
