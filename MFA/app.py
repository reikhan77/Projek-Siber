import base64
import hmac
import io
import os
import secrets
import sqlite3
import string
import time
from datetime import datetime

import pyotp
import qrcode
from cryptography.fernet import Fernet
from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "mfa_demo.db")
FERNET_KEY_PATH = os.path.join(BASE_DIR, ".fernet_key")
ISSUER_NAME = "LabKeamananSiber"
TOTP_INTERVAL_SECONDS = 30
MAX_OTP_ATTEMPTS = 5
BACKUP_CODE_COUNT = 5
BACKUP_CODE_LENGTH = 8

app = Flask(__name__)
# Secret key untuk menandatangani session cookie Flask agar tidak hilang saat auto-reload
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-local-mfa-secret-key")


# =============================================================================
# Encryption at Rest (AES-128 CBC + HMAC-SHA256 via Fernet)
# =============================================================================


def load_or_create_fernet_key() -> bytes:
    """
    Memuat kunci simetris Fernet dari file lokal `.fernet_key`, atau membuat kunci
    baru secara otomatis jika belum tersedia.
    """
    if os.path.exists(FERNET_KEY_PATH):
        with open(FERNET_KEY_PATH, "rb") as f:
            key = f.read().strip()
            if key:
                return key

    key = Fernet.generate_key()
    with open(FERNET_KEY_PATH, "wb") as f:
        f.write(key)
    return key


def get_fernet() -> Fernet:
    """Mengembalikan instance Fernet untuk enkripsi/dekripsi totp_secret."""
    return Fernet(load_or_create_fernet_key())


def encrypt_secret(plain_secret: str) -> str:
    """Mengenkripsi TOTP secret Base32 sebelum disimpan ke database SQLite."""
    return get_fernet().encrypt(plain_secret.encode("utf-8")).decode("utf-8")


def decrypt_secret(encrypted_secret: str) -> str:
    """Mendekripsi TOTP secret hanya saat pembuatan QR Code atau verifikasi OTP."""
    return get_fernet().decrypt(encrypted_secret.encode("utf-8")).decode("utf-8")


# =============================================================================
# Manajemen Database SQLite
# =============================================================================


def get_db() -> sqlite3.Connection:
    """Membuka koneksi SQLite per-request dan menyimpannya di context Flask (g)."""
    if "db" not in g:
        conn = sqlite3.connect(DATABASE_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exception: BaseException | None) -> None:
    """Menutup koneksi SQLite otomatis setelah request selesai."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Membuat dan memigrasikan skema database SQLite secara otomatis saat startup."""
    conn = sqlite3.connect(DATABASE_PATH)
    try:
        conn.executescript(
            """
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                totp_secret TEXT NOT NULL,
                mfa_enabled INTEGER NOT NULL DEFAULT 0,
                last_totp_step INTEGER DEFAULT NULL
            );

            CREATE TABLE IF NOT EXISTS backup_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                is_used INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS login_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                status TEXT NOT NULL,
                method TEXT NOT NULL,
                detail TEXT
            );

            CREATE TABLE IF NOT EXISTS user_sessions (
                session_token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                user_agent TEXT NOT NULL,
                created_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );
            """
        )

        # Migrasi otomatis jika mfa_demo.db berasal dari versi sebelum kolom last_totp_step ada
        columns = {
            row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "last_totp_step" not in columns:
            conn.execute(
                "ALTER TABLE users ADD COLUMN last_totp_step INTEGER DEFAULT NULL;"
            )

        conn.commit()
    finally:
        conn.close()


# Pastikan kunci Fernet dan skema database selalu siap saat modul di-load
load_or_create_fernet_key()
init_db()


# =============================================================================
# Helper Kriptografi, TOTP Anti-Replay, Backup Code, dan Manajemen Sesi
# =============================================================================


def log_login_event(username: str, status: str, method: str, detail: str) -> None:
    """Mencatat aktivitas autentikasi ke tabel login_logs."""
    db = get_db()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db.execute(
        """
        INSERT INTO login_logs (username, timestamp, status, method, detail)
        VALUES (?, ?, ?, ?, ?)
        """,
        (username, timestamp, status, method, detail),
    )
    db.commit()


def get_user_by_id(user_id: int) -> sqlite3.Row | None:
    """Mengambil data user berdasarkan ID."""
    db = get_db()
    return db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def get_user_by_username(username: str) -> sqlite3.Row | None:
    """Mengambil data user berdasarkan username."""
    db = get_db()
    return db.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()


def create_user_session(user_id: int) -> str:
    """Mencatat sesi aktif baru di tabel user_sessions dan mengembalikan token sesi."""
    token = secrets.token_urlsafe(32)
    user_agent = (request.headers.get("User-Agent") or "Unknown Client")[:180]
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db = get_db()
    db.execute(
        """
        INSERT INTO user_sessions (session_token, user_id, user_agent, created_at, is_active)
        VALUES (?, ?, ?, ?, 1)
        """,
        (token, user_id, user_agent, created_at),
    )
    db.commit()
    return token


def get_authenticated_user() -> tuple[sqlite3.Row | None, str | None, bool]:
    """
    Memvalidasi session cookie terhadap tabel `user_sessions`.
    Mengembalikan `(user, session_token, was_revoked)`.
    """
    user_id = session.get("user_id")
    session_token = session.get("session_token")
    if not user_id or not session_token:
        return (None, None, False)

    db = get_db()
    sess_row = db.execute(
        """
        SELECT session_token FROM user_sessions
        WHERE session_token = ? AND user_id = ? AND is_active = 1
        """,
        (session_token, user_id),
    ).fetchone()
    if sess_row is None:
        session.clear()
        return (None, None, True)

    user = get_user_by_id(user_id)
    if user is None:
        session.clear()
        return (None, None, True)

    return (user, session_token, False)


def generate_qr_base64(otpauth_uri: str) -> str:
    """
    Mengubah URI provisioning otpauth://totp/... menjadi gambar PNG QR Code
    dalam format Base64 inline agar bisa dirender langsung di tag <img> HTML.
    """
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(otpauth_uri)
    qr.make(fit=True)

    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode("utf-8")


def generate_backup_codes(
    count: int = BACKUP_CODE_COUNT, length: int = BACKUP_CODE_LENGTH
) -> list[str]:
    """
    Membuat daftar Backup Code acak menggunakan modul `secrets` (CSPRNG)
    agar tidak dapat ditebak seperti PRNG biasa.
    """
    alphabet = string.ascii_uppercase + string.digits
    return [
        "".join(secrets.choice(alphabet) for _ in range(length))
        for _ in range(count)
    ]


def verify_totp_with_anti_replay(
    plain_secret: str,
    otp_code: str,
    last_totp_step: int | None,
    valid_window: int = 1,
) -> tuple[str, int | None]:
    """
    Memverifikasi kode TOTP 6-digit (RFC 6238) sekaligus mencegah Replay Attack.

    Mengembalikan:
      - ("VALID", matched_step)   -> kode cocok & step > last_totp_step
      - ("REPLAY", matched_step)  -> kode cocok namun step <= last_totp_step
      - ("INVALID", None)         -> kode tidak cocok pada jendela waktu saat ini
    """
    if not otp_code.isdigit() or len(otp_code) != 6:
        return ("INVALID", None)

    totp = pyotp.TOTP(plain_secret, interval=TOTP_INTERVAL_SECONDS)
    current_step = int(time.time()) // TOTP_INTERVAL_SECONDS

    # Prioritaskan step saat ini (0), lalu toleransi clock skew (-1, +1)
    offsets = [0]
    for delta in range(1, valid_window + 1):
        offsets.extend((-delta, delta))

    matched_step: int | None = None
    for offset in offsets:
        candidate_step = current_step + offset
        if candidate_step < 0:
            continue
        expected_code = totp.at(for_time=candidate_step * TOTP_INTERVAL_SECONDS)
        if hmac.compare_digest(expected_code, otp_code):
            matched_step = candidate_step
            break

    if matched_step is None:
        return ("INVALID", None)

    # Anti-Replay Check: tolak jika time_step sudah pernah digunakan sebelumnya
    if last_totp_step is not None and matched_step <= last_totp_step:
        return ("REPLAY", matched_step)

    return ("VALID", matched_step)


# =============================================================================
# Routing Aplikasi
# =============================================================================


@app.route("/")
def index():
    """Mengarahkan pengunjung sesuai status sesi autentikasi saat ini."""
    user, _, was_revoked = get_authenticated_user()
    if user is not None:
        return redirect(url_for("dashboard"))
    if was_revoked:
        flash("Sesi Anda telah dicabut atau kedaluwarsa. Silakan login kembali.", "warning")
        return redirect(url_for("login"))

    pending_id = session.get("pending_user_id")
    if pending_id:
        pending_user = get_user_by_id(pending_id)
        if pending_user is None:
            session.clear()
            return redirect(url_for("login"))
        if pending_user["mfa_enabled"] == 0:
            return redirect(url_for("setup_mfa"))
        return redirect(url_for("verify_otp"))

    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    """
    Registrasi akun baru:
    1. Password di-hash menggunakan salted hashing (generate_password_hash).
    2. Secret TOTP Base32 acak dibuat dengan pyotp.random_base32(), lalu dienkripsi
       dengan Fernet sebelum disimpan ke SQLite (Encryption at Rest).
    3. User diarahkan ke /setup-mfa dengan mfa_enabled = 0.
    """
    user, _, _ = get_authenticated_user()
    if user is not None:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(username) < 3:
            flash("Username minimal 3 karakter.", "error")
            return render_template("register.html")

        if len(password) < 6:
            flash("Password minimal 6 karakter.", "error")
            return render_template("register.html")

        if confirm_password and password != confirm_password:
            flash("Konfirmasi password tidak cocok.", "error")
            return render_template("register.html")

        if get_user_by_username(username) is not None:
            flash("Username sudah terdaftar. Silakan gunakan username lain.", "error")
            return render_template("register.html")

        # Salted password hashing (PBKDF2/scrypt dari Werkzeug)
        password_hash = generate_password_hash(password)

        # Generate secret TOTP Base32 lalu enkripsi dengan Fernet (AES-CBC + HMAC)
        plain_totp_secret = pyotp.random_base32()
        encrypted_totp_secret = encrypt_secret(plain_totp_secret)

        db = get_db()
        cursor = db.execute(
            """
            INSERT INTO users (username, password_hash, totp_secret, mfa_enabled, last_totp_step)
            VALUES (?, ?, ?, 0, NULL)
            """,
            (username, password_hash, encrypted_totp_secret),
        )
        db.commit()

        session.clear()
        session["pending_user_id"] = cursor.lastrowid
        flash(
            "Registrasi berhasil! Pindai QR Code berikut untuk mengaktifkan MFA.",
            "success",
        )
        return redirect(url_for("setup_mfa"))

    return render_template("register.html")


@app.route("/setup-mfa", methods=["GET", "POST"])
def setup_mfa():
    """
    Halaman Aktivasi MFA (TOTP RFC 6238):
    - Hanya dapat diakses jika ada `pending_user_id` dan `mfa_enabled == 0`.
    - Mendekripsi totp_secret hanya saat render QR Code dan verifikasi OTP.
    - Mencatat `last_totp_step` serta membuat sesi aktif di `user_sessions`.
    """
    pending_id = session.get("pending_user_id")
    if not pending_id:
        flash("Silakan login atau registrasi terlebih dahulu.", "warning")
        return redirect(url_for("login"))

    user = get_user_by_id(pending_id)
    if user is None:
        session.clear()
        flash("Sesi pengguna tidak ditemukan. Silakan ulangi login.", "error")
        return redirect(url_for("login"))

    if user["mfa_enabled"] == 1:
        flash("MFA pada akun ini sudah aktif. Silakan masukkan kode OTP.", "info")
        return redirect(url_for("verify_otp"))

    # Dekripsi totp_secret hanya saat dibutuhkan untuk provisioning URI & verifikasi
    plain_secret = decrypt_secret(user["totp_secret"])
    totp = pyotp.TOTP(plain_secret, interval=TOTP_INTERVAL_SECONDS)
    otpauth_uri = totp.provisioning_uri(
        name=user["username"],
        issuer_name=ISSUER_NAME,
    )
    qr_b64 = generate_qr_base64(otpauth_uri)

    if request.method == "POST":
        otp_code = request.form.get("otp_code", "").strip().replace(" ", "")
        status, matched_step = verify_totp_with_anti_replay(
            plain_secret, otp_code, user["last_totp_step"], valid_window=1
        )

        if status != "VALID" or matched_step is None:
            flash(
                "Kode OTP tidak valid. Pastikan kode 6 digit sesuai dan jam perangkat sinkron.",
                "error",
            )
            return render_template(
                "setup_mfa.html",
                username=user["username"],
                totp_secret=plain_secret,
                qr_b64=qr_b64,
            )

        # Aktivasi MFA, simpan last_totp_step (anti-replay), dan generate 5 Backup Code
        plain_codes = generate_backup_codes()
        db = get_db()
        db.execute(
            "UPDATE users SET mfa_enabled = 1, last_totp_step = ? WHERE id = ?",
            (matched_step, user["id"]),
        )
        db.execute("DELETE FROM backup_codes WHERE user_id = ?", (user["id"],))
        for code in plain_codes:
            db.execute(
                """
                INSERT INTO backup_codes (user_id, code_hash, is_used)
                VALUES (?, ?, 0)
                """,
                (user["id"], generate_password_hash(code)),
            )
        db.commit()

        session_token = create_user_session(user["id"])
        log_login_event(
            user["username"],
            "SUCCESS",
            "TOTP",
            f"MFA TOTP berhasil diaktifkan (time_step {matched_step}) dan sesi dimulai",
        )

        session.pop("pending_user_id", None)
        session.pop("otp_attempts", None)
        session["user_id"] = user["id"]
        session["session_token"] = session_token
        session["fresh_backup_codes"] = plain_codes

        flash(
            "MFA berhasil diaktifkan! Simpan Backup Code di bawah ini sebelum melanjutkan.",
            "success",
        )
        return redirect(url_for("backup_codes"))

    return render_template(
        "setup_mfa.html",
        username=user["username"],
        totp_secret=plain_secret,
        qr_b64=qr_b64,
    )


@app.route("/backup-codes")
def backup_codes():
    """Menampilkan 5 Backup Code hanya satu kali setelah aktivasi MFA berhasil."""
    user, _, was_revoked = get_authenticated_user()
    if user is None:
        if was_revoked:
            flash("Sesi Anda telah dicabut. Silakan login kembali.", "warning")
        return redirect(url_for("login"))

    codes = session.pop("fresh_backup_codes", None)
    if not codes:
        flash(
            "Backup Code hanya ditampilkan satu kali saat aktivasi MFA.",
            "info",
        )
        return redirect(url_for("dashboard"))

    return render_template(
        "backup_codes.html", codes=codes, username=user["username"]
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    """
    Login Tahap 1 (Knowledge Factor — Username & Password):
    - Memverifikasi hash password dengan check_password_hash.
    - Jika mfa_enabled == 0 -> arahkan ke /setup-mfa.
    - Jika mfa_enabled == 1 -> simpan pending_user_id & otp_attempts = 0, arahkan ke /verify-otp.
    """
    auth_user, _, _ = get_authenticated_user()
    if auth_user is not None:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = get_user_by_username(username)
        if user is None or not check_password_hash(user["password_hash"], password):
            log_login_event(
                username or "(kosong)",
                "FAILED",
                "PASSWORD",
                "Username tidak ditemukan atau password salah",
            )
            flash("Username atau password salah.", "error")
            return render_template("login.html", username=username)

        session.clear()
        session["pending_user_id"] = user["id"]

        if user["mfa_enabled"] == 0:
            log_login_event(
                user["username"],
                "SUCCESS",
                "PASSWORD",
                "Password valid; akun belum mengaktifkan MFA",
            )
            flash("Selesaikan aktivasi MFA terlebih dahulu untuk melanjutkan.", "info")
            return redirect(url_for("setup_mfa"))

        session["otp_attempts"] = 0
        log_login_event(
            user["username"],
            "SUCCESS",
            "PASSWORD",
            "Verifikasi tahap 1 (password) berhasil; menunggu kode OTP",
        )
        return redirect(url_for("verify_otp"))

    return render_template("login.html")


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    """
    Login Tahap 2 (Possession Factor — TOTP 6-digit atau Backup Code 8-karakter):
    - Mendekripsi totp_secret saat verifikasi.
    - Menerapkan Anti-Replay Protection (menolak time_step <= last_totp_step).
    - Membatasi percobaan gagal maksimal 5 kali (status LOCKED).
    - Mengirim unix_time & time_step untuk Live Crypto Inspector.
    """
    pending_id = session.get("pending_user_id")
    if not pending_id:
        flash("Silakan login menggunakan username dan password terlebih dahulu.", "warning")
        return redirect(url_for("login"))

    user = get_user_by_id(pending_id)
    if user is None:
        session.clear()
        flash("Sesi pengguna tidak valid. Silakan login kembali.", "error")
        return redirect(url_for("login"))

    if user["mfa_enabled"] == 0:
        return redirect(url_for("setup_mfa"))

    attempts = session.get("otp_attempts", 0)

    if request.method == "POST":
        raw_code = request.form.get("code", "").strip()
        otp_candidate = raw_code.replace(" ", "")
        backup_candidate = raw_code.replace(" ", "").upper()

        verified_method: str | None = None
        verified_detail = ""
        replay_detected_step: int | None = None

        # 1. Cek TOTP 6-digit beserta Anti-Replay Protection
        if otp_candidate.isdigit() and len(otp_candidate) == 6:
            plain_secret = decrypt_secret(user["totp_secret"])
            totp_status, matched_step = verify_totp_with_anti_replay(
                plain_secret,
                otp_candidate,
                user["last_totp_step"],
                valid_window=1,
            )
            if totp_status == "VALID" and matched_step is not None:
                db = get_db()
                db.execute(
                    "UPDATE users SET last_totp_step = ? WHERE id = ?",
                    (matched_step, user["id"]),
                )
                db.commit()
                verified_method = "TOTP"
                verified_detail = (
                    f"Verifikasi kode TOTP 6 digit berhasil (time_step {matched_step})"
                )
            elif totp_status == "REPLAY":
                replay_detected_step = matched_step

        # 2. Jika bukan TOTP valid dan bukan replay, cek Backup Code sekali pakai
        if (
            verified_method is None
            and replay_detected_step is None
            and backup_candidate
        ):
            db = get_db()
            unused_codes = db.execute(
                "SELECT id, code_hash FROM backup_codes WHERE user_id = ? AND is_used = 0",
                (user["id"],),
            ).fetchall()
            for row in unused_codes:
                if check_password_hash(row["code_hash"], backup_candidate):
                    db.execute(
                        "UPDATE backup_codes SET is_used = 1 WHERE id = ?",
                        (row["id"],),
                    )
                    db.commit()
                    verified_method = "BACKUP_CODE"
                    verified_detail = (
                        "Verifikasi menggunakan Backup Code sekali pakai berhasil"
                    )
                    break

        if verified_method is not None:
            session_token = create_user_session(user["id"])
            session.pop("pending_user_id", None)
            session.pop("otp_attempts", None)
            session["user_id"] = user["id"]
            session["session_token"] = session_token

            log_login_event(
                user["username"],
                "SUCCESS",
                verified_method,
                verified_detail,
            )
            flash("Login berhasil! Selamat datang di Security Operations Dashboard.", "success")
            return redirect(url_for("dashboard"))

        # Catat kegagalan atau Replay Attack
        attempts += 1
        session["otp_attempts"] = attempts

        if replay_detected_step is not None:
            log_login_event(
                user["username"],
                "REPLAY_BLOCKED",
                "TOTP",
                (
                    f"Replay Attack Detected: kode TOTP untuk time_step "
                    f"{replay_detected_step} sudah pernah digunakan "
                    f"(percobaan {attempts}/{MAX_OTP_ATTEMPTS})"
                ),
            )
        else:
            attempt_method = (
                "TOTP"
                if (otp_candidate.isdigit() and len(otp_candidate) == 6)
                else "BACKUP_CODE"
            )
            log_login_event(
                user["username"],
                "FAILED",
                attempt_method,
                f"Kode OTP/Backup Code salah (percobaan {attempts}/{MAX_OTP_ATTEMPTS})",
            )

        if attempts >= MAX_OTP_ATTEMPTS:
            session.pop("pending_user_id", None)
            session.pop("otp_attempts", None)
            log_login_event(
                user["username"],
                "LOCKED",
                "LOCKED",
                f"Sesi login dikunci setelah {MAX_OTP_ATTEMPTS} kali percobaan MFA gagal",
            )
            flash(
                "Terlalu banyak percobaan gagal (5/5). Sesi login dikunci, silakan login ulang.",
                "error",
            )
            return redirect(url_for("login"))

        remaining = MAX_OTP_ATTEMPTS - attempts
        if replay_detected_step is not None:
            flash(
                f"Replay Attack Detected! Kode OTP untuk time step {replay_detected_step} "
                f"sudah pernah dipakai. Tunggu kode 30 detik berikutnya. Sisa percobaan: {remaining}.",
                "error",
            )
        else:
            flash(
                f"Kode tidak valid atau sudah digunakan. Sisa percobaan: {remaining}.",
                "error",
            )
        return redirect(url_for("verify_otp"))

    unix_time = int(time.time())
    time_step = unix_time // TOTP_INTERVAL_SECONDS
    seconds_remaining = TOTP_INTERVAL_SECONDS - (unix_time % TOTP_INTERVAL_SECONDS)

    return render_template(
        "verify_otp.html",
        username=user["username"],
        attempts=attempts,
        max_attempts=MAX_OTP_ATTEMPTS,
        unix_time=unix_time,
        time_step=time_step,
        seconds_remaining=seconds_remaining,
    )


@app.route("/dashboard")
def dashboard():
    """Dashboard keamanan terproteksi dengan validasi session_token di DB."""
    user, current_token, was_revoked = get_authenticated_user()
    if user is None:
        if was_revoked:
            flash("Sesi Anda telah dicabut atau tidak lagi aktif. Silakan login kembali.", "warning")
        else:
            flash("Silakan login terlebih dahulu untuk mengakses dashboard.", "warning")
        return redirect(url_for("login"))

    db = get_db()
    unused_row = db.execute(
        "SELECT COUNT(*) AS cnt FROM backup_codes WHERE user_id = ? AND is_used = 0",
        (user["id"],),
    ).fetchone()
    total_row = db.execute(
        "SELECT COUNT(*) AS cnt FROM backup_codes WHERE user_id = ?",
        (user["id"],),
    ).fetchone()

    active_sessions = db.execute(
        """
        SELECT session_token, user_agent, created_at, is_active
        FROM user_sessions
        WHERE user_id = ? AND is_active = 1
        ORDER BY created_at DESC
        """,
        (user["id"],),
    ).fetchall()

    logs = db.execute(
        """
        SELECT timestamp, status, method, detail
        FROM login_logs
        WHERE username = ?
        ORDER BY id DESC
        LIMIT 25
        """,
        (user["username"],),
    ).fetchall()

    return render_template(
        "dashboard.html",
        user=user,
        current_token=current_token,
        active_sessions=active_sessions,
        active_session_count=len(active_sessions),
        unused_backup_codes=unused_row["cnt"] if unused_row else 0,
        total_backup_codes=total_row["cnt"] if total_row else 0,
        logs=logs,
    )


@app.route("/revoke-sessions", methods=["POST"])
def revoke_sessions():
    """Menonaktifkan seluruh sesi aktif lain milik user kecuali sesi yang sedang dipakai."""
    user, current_token, was_revoked = get_authenticated_user()
    if user is None:
        if was_revoked:
            flash("Sesi Anda telah dicabut. Silakan login kembali.", "warning")
        return redirect(url_for("login"))

    db = get_db()
    cursor = db.execute(
        """
        UPDATE user_sessions
        SET is_active = 0
        WHERE user_id = ? AND session_token != ? AND is_active = 1
        """,
        (user["id"], current_token),
    )
    db.commit()
    revoked_count = cursor.rowcount

    log_login_event(
        user["username"],
        "SUCCESS",
        "SESSION",
        f"Pencabutan sesi lain: {revoked_count} sesi dinonaktifkan",
    )
    if revoked_count > 0:
        flash(f"{revoked_count} sesi aktif lainnya berhasil dicabut.", "success")
    else:
        flash("Tidak ada sesi aktif lainnya untuk dicabut.", "info")
    return redirect(url_for("dashboard"))


@app.route("/reset-mfa", methods=["POST"])
def reset_mfa():
    """
    Key Rotation / Reset MFA Secret:
    Memerlukan konfirmasi password ulang sebelum membuat secret Fernet baru,
    menghapus backup code lama, mencabut seluruh sesi aktif, dan mewajibkan
    pemindaian QR Code baru di /setup-mfa.
    """
    user, _, was_revoked = get_authenticated_user()
    if user is None:
        if was_revoked:
            flash("Sesi Anda telah dicabut. Silakan login kembali.", "warning")
        return redirect(url_for("login"))

    confirm_password = request.form.get("confirm_password", "")
    if not confirm_password or not check_password_hash(
        user["password_hash"], confirm_password
    ):
        log_login_event(
            user["username"],
            "FAILED",
            "PASSWORD",
            "Gagal Reset MFA Secret: konfirmasi password tidak cocok",
        )
        flash("Konfirmasi password salah. Reset MFA Secret dibatalkan.", "error")
        return redirect(url_for("dashboard"))

    new_plain_secret = pyotp.random_base32()
    new_encrypted_secret = encrypt_secret(new_plain_secret)

    db = get_db()
    db.execute(
        """
        UPDATE users
        SET totp_secret = ?, mfa_enabled = 0, last_totp_step = NULL
        WHERE id = ?
        """,
        (new_encrypted_secret, user["id"]),
    )
    db.execute("DELETE FROM backup_codes WHERE user_id = ?", (user["id"],))
    db.execute(
        "UPDATE user_sessions SET is_active = 0 WHERE user_id = ?",
        (user["id"],),
    )
    db.commit()

    log_login_event(
        user["username"],
        "SUCCESS",
        "PASSWORD",
        "Reset MFA Secret (Key Rotation) berhasil; seluruh sesi dicabut & wajib setup QR baru",
    )

    session.clear()
    session["pending_user_id"] = user["id"]
    flash(
        "MFA Secret berhasil dirotasi! Pindai QR Code baru untuk mengaktifkan kembali MFA.",
        "success",
    )
    return redirect(url_for("setup_mfa"))


@app.route("/logout", methods=["GET", "POST"])
def logout():
    """Menonaktifkan session_token di database dan membersihkan Flask session."""
    session_token = session.get("session_token")
    if session_token:
        db = get_db()
        db.execute(
            "UPDATE user_sessions SET is_active = 0 WHERE session_token = ?",
            (session_token,),
        )
        db.commit()

    session.clear()
    flash("Anda berhasil keluar dari sesi.", "info")
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", "5050"))
    app.run(host="127.0.0.1", port=port, debug=True)
