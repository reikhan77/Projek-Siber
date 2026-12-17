# Prototipe Aplikasi Web MFA Berbasis TOTP (RFC 6238)

Prototipe aplikasi web lokal untuk demonstrasi **Multi-Factor Authentication (MFA)** menggunakan **Time-based One-Time Password (TOTP — RFC 6238)** dengan Python, Flask, `cryptography`, dan SQLite. Dibuat untuk tugas mata kuliah **Pengantar Keamanan Siber**.

> **Catatan:** Aplikasi ini merupakan **simulasi edukasi MFA lokal** dan tidak ditujukan untuk lingkungan produksi tanpa penguatan keamanan tambahan (HTTPS, rate-limiting persisten terdistribusi, proteksi CSRF, dll.).

## Fitur Keamanan & Edukasi

1. **Encryption at Rest (`Fernet`)**
   - `totp_secret` dienkripsi menggunakan `cryptography.fernet.Fernet` (AES-128 CBC + HMAC-SHA256) sebelum disimpan ke SQLite, dan didekripsi hanya saat pembuatan QR Code atau verifikasi OTP.
   - Kunci simetris disimpan secara konsisten di file lokal `.fernet_key` (dibuat otomatis jika belum ada).
2. **Anti-Replay Protection (RFC 6238)**
   - Kolom `last_totp_step` pada tabel `users` menyimpan time-step terakhir yang berhasil digunakan.
   - Percobaan penggunaan ulang kode OTP pada `time_step <= last_totp_step` akan ditolak sebagai **Replay Attack Detected** (`REPLAY_BLOCKED` di `login_logs`).
3. **Manajemen Sesi & Key Rotation (`/dashboard`)**
   - Tabel `user_sessions` melacak `session_token`, `user_agent`, `created_at`, dan `is_active`. Setiap akses dashboard memvalidasi bahwa `session_token` masih aktif di database.
   - **Cabut Semua Sesi Lain**: Menolak seluruh sesi aktif lain milik pengguna secara instan.
   - **Reset MFA Secret (Key Rotation)**: Memerlukan konfirmasi password sebelum menghasilkan secret terenkripsi baru, menghapus backup code lama, mencabut seluruh sesi aktif, dan mewajibkan pemindaian QR Code baru.
4. **Live Crypto Inspector (`/verify-otp`)**
   - Menampilkan countdown timer real-time 30 detik dengan progress bar serta **TOTP Inspector** (`Unix Timestamp` dan `Time Step = floor(UnixTime / 30)`).
5. **Registrasi, Setup QR Code, Backup Codes & Login 2 Tahap**
   - Password di-hash dengan `werkzeug.security.generate_password_hash`.
   - URI `otpauth://totp/...` (`issuer_name="LabKeamananSiber"`) dirender sebagai QR Code Base64 inline + input manual.
   - 5 Backup Code acak (8 karakter alfanumerik via `secrets`) disimpan ter-hash dan ditampilkan satu kali.
   - Batas maksimal 5 kali gagal di `/verify-otp` akan mengunci sesi (`LOCKED`).

## Struktur Direktori

```text
MFA/
├── app.py                  # Aplikasi utama Flask, Fernet encryption, anti-replay, session management
├── requirements.txt        # Daftar dependensi Python
├── README.md               # Dokumentasi instalasi dan penggunaan
├── .fernet_key             # Kunci lokal Fernet (dibuat otomatis saat pertama dijalankan)
├── mfa_demo.db             # Database SQLite (dibuat otomatis saat pertama dijalankan)
├── static/
│   └── style.css           # Tema Dark Mode Cyber (HTML/CSS murni)
└── templates/
    ├── base.html
    ├── register.html
    ├── login.html
    ├── setup_mfa.html
    ├── backup_codes.html
    ├── verify_otp.html
    └── dashboard.html
```

## Cara Instalasi & Menjalankan di Localhost

### 1. Buat dan aktifkan virtual environment (disarankan)

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Instal dependensi

```bash
pip install -r requirements.txt
```

### 3. Jalankan server Flask

```bash
python app.py
```

Aplikasi berjalan secara default di:
**http://127.0.0.1:5050**

> Anda juga dapat mengganti port lewat environment variable `PORT` (mis. `$env:PORT="5055"; python app.py`) dan secret cookie via `FLASK_SECRET_KEY`.

## Skema Database SQLite (`mfa_demo.db`)

- `users`: `id`, `username` (unique), `password_hash`, `totp_secret` (Fernet ciphertext), `mfa_enabled`, `last_totp_step`
- `backup_codes`: `id`, `user_id`, `code_hash`, `is_used`
- `login_logs`: `id`, `username`, `timestamp`, `status` (`SUCCESS`/`FAILED`/`REPLAY_BLOCKED`/`LOCKED`), `method`, `detail`
- `user_sessions`: `session_token`, `user_id`, `user_agent`, `created_at`, `is_active`

## Skenario Uji Coba Presentasi

1. Buka `http://127.0.0.1:5050/register` dan buat akun baru.
2. Pindai QR Code pada `/setup-mfa` menggunakan **Google Authenticator** atau **Aegis**, aktifkan MFA dengan 1 kode OTP, dan simpan 5 **Backup Code** yang tampil sekali saja.
3. Logout, lalu uji pada `/login` & `/verify-otp`:
   - Amati **TOTP Inspector** (`Unix Timestamp`, `Time Step`, dan countdown 30 detik).
   - Login dengan TOTP valid -> masuk `/dashboard` (`SUCCESS`).
   - Logout dan coba login ulang dengan **kode TOTP yang sama** pada jendela 30 detik yang sama -> ditolak dengan **Replay Attack Detected** (`REPLAY_BLOCKED`).
   - Login dari 2 browser/tab berbeda, lalu klik **Cabut Semua Sesi Lain** di `/dashboard` -> sesi tab lainnya otomatis tercabut saat refresh.
   - Uji **Reset MFA Secret** dengan konfirmasi password -> seluruh sesi dicabut dan akun diarahkan ke `/setup-mfa` dengan QR Code baru.
