import json
import os
import time
import cv2
import numpy as np
import pyotp
from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, jsonify, render_template, request
from PIL import ImageGrab

app = Flask(__name__, template_folder="tampilan", static_folder="tampilan", static_url_path="")

FOLDER = os.path.dirname(os.path.abspath(__file__))
FILE_DATA = os.path.join(FOLDER, "akun.dat")
FILE_KUNCI = os.path.join(FOLDER, "kunci.key")


def ambil_kunci():
    if not os.path.exists(FILE_KUNCI):
        with open(FILE_KUNCI, "wb") as f:
            f.write(Fernet.generate_key())
    with open(FILE_KUNCI, "rb") as f:
        return Fernet(f.read())


def muat():
    if not os.path.exists(FILE_DATA):
        return []
    try:
        with open(FILE_DATA, "rb") as f:
            return json.loads(ambil_kunci().decrypt(f.read()))
    except (InvalidToken, json.JSONDecodeError):
        return []


def simpan(daftar):
    with open(FILE_DATA, "wb") as f:
        f.write(ambil_kunci().encrypt(json.dumps(daftar).encode()))


def tambah_akun(nama, secret):
    secret = secret.replace(" ", "").upper()
    try:
        pyotp.TOTP(secret).now()
        if not secret:
            raise ValueError
    except ValueError:
        return False, "Secret key tidak valid"

    daftar = muat()
    if any(a["secret"] == secret for a in daftar):
        return False, "Akun sudah ada"

    daftar.append({"nama": nama.strip() or "Akun", "secret": secret})
    simpan(daftar)
    return True, "Akun berhasil ditambahkan"


def baca_qr(gambar):
    teks = cv2.QRCodeDetector().detectAndDecode(gambar)[0]
    if not teks.startswith("otpauth://totp/"):
        return False, "QR tidak ditemukan atau bukan kode TOTP"
    try:
        otp = pyotp.parse_uri(teks)
    except ValueError:
        return False, "Format QR tidak valid"
    nama = f"{otp.issuer} ({otp.name})" if otp.issuer else otp.name
    return tambah_akun(nama, otp.secret)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/kode")
def api_kode():
    daftar = muat()
    sisa = 30 - int(time.time()) % 30
    hasil = []
    for a in daftar:
        angka = pyotp.TOTP(a["secret"]).now()
        hasil.append({"nama": a["nama"], "secret": a["secret"], "kode": angka})
    return jsonify({"sisa": sisa, "akun": hasil})


@app.route("/api/tambah", methods=["POST"])
def api_tambah():
    data = request.get_json() or {}
    ok, pesan = tambah_akun(data.get("nama", ""), data.get("secret", ""))
    return jsonify({"ok": ok, "pesan": pesan})


@app.route("/api/edit", methods=["POST"])
def api_edit():
    data = request.get_json() or {}
    secret = data.get("secret", "")
    nama = data.get("nama", "").strip()
    if not nama:
        return jsonify({"ok": False, "pesan": "Nama tidak boleh kosong"})
    daftar = muat()
    for a in daftar:
        if a["secret"] == secret:
            a["nama"] = nama
            simpan(daftar)
            return jsonify({"ok": True, "pesan": "Nama akun diperbarui"})
    return jsonify({"ok": False, "pesan": "Akun tidak ditemukan"})


@app.route("/api/hapus", methods=["POST"])
def api_hapus():
    secret = (request.get_json() or {}).get("secret", "")
    daftar = [a for a in muat() if a["secret"] != secret]
    simpan(daftar)
    return jsonify({"ok": True})


@app.route("/api/scan-gambar", methods=["POST"])
def api_scan_gambar():
    file = request.files.get("gambar")
    if not file:
        return jsonify({"ok": False, "pesan": "File tidak dipilih"})
    data = np.frombuffer(file.read(), dtype=np.uint8)
    gambar = cv2.imdecode(data, cv2.IMREAD_GRAYSCALE)
    if gambar is None:
        return jsonify({"ok": False, "pesan": "Gagal membaca gambar"})
    ok, pesan = baca_qr(gambar)
    return jsonify({"ok": ok, "pesan": pesan})


@app.route("/api/scan-layar", methods=["POST"])
def api_scan_layar():
    foto = ImageGrab.grab()
    gambar = cv2.cvtColor(np.array(foto), cv2.COLOR_RGB2GRAY)
    ok, pesan = baca_qr(gambar)
    return jsonify({"ok": ok, "pesan": pesan})


if __name__ == "__main__":
    app.run(port=5051, debug=False)
