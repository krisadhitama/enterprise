"""Backend Adhitama Enterprise: login CEO + chat karyawan lewat Claude API."""
import os, time, hmac, hashlib, json, pathlib, datetime
from typing import Literal
from fastapi import FastAPI, HTTPException, Header
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
import anthropic

MODEL = os.getenv("MODEL", "claude-sonnet-5-5")
CEO_PASSWORD = os.environ["CEO_PASSWORD"]
SECRET = os.environ["APP_SECRET"].encode()
DAILY_CAP = int(os.getenv("DAILY_TOKEN_CAP", "300000"))  # batas token/hari (input+output)
# Di Vercel hanya /tmp yang bisa ditulis, dan isinya sementara.
USAGE_FILE = pathlib.Path(os.getenv("USAGE_FILE", "/tmp/usage.json" if os.getenv("VERCEL") else "usage.json"))

client = anthropic.Anthropic()  # membaca ANTHROPIC_API_KEY dari environment
app = FastAPI()


# ---------- Autentikasi (satu akun CEO) ----------
def _sign(exp: str) -> str:
    return hmac.new(SECRET, exp.encode(), hashlib.sha256).hexdigest()

def make_token() -> str:
    exp = str(int(time.time()) + 12 * 3600)
    return f"{exp}.{_sign(exp)}"

def require_auth(authorization: str | None):
    token = (authorization or "").removeprefix("Bearer ")
    try:
        exp, sig = token.split(".")
        ok = hmac.compare_digest(sig, _sign(exp)) and int(exp) > time.time()
    except ValueError:
        ok = False
    if not ok:
        raise HTTPException(401, "Sesi tidak valid. Silakan login lagi.")

class LoginIn(BaseModel):
    password: str = Field(max_length=200)

@app.post("/api/login")
def login(body: LoginIn):
    time.sleep(1)  # memperlambat tebak-tebakan kata sandi
    if not hmac.compare_digest(body.password.encode(), CEO_PASSWORD.encode()):
        raise HTTPException(401, "Kata sandi salah.")
    return {"token": make_token()}

@app.get("/api/health")
def health():
    return {"ok": True, "model": MODEL}


# ---------- Pencatat pemakaian ----------
def _load():
    try:
        return json.loads(USAGE_FILE.read_text())
    except Exception:
        return {}

def used_today(data) -> int:
    return sum(v["in"] + v["out"] for v in data.get(str(datetime.date.today()), {}).values())

def record(emp: str, tin: int, tout: int):
    data = _load()
    day = data.setdefault(str(datetime.date.today()), {})
    e = day.setdefault(emp, {"in": 0, "out": 0})
    e["in"] += tin
    e["out"] += tout
    USAGE_FILE.write_text(json.dumps(data))

@app.get("/api/usage")
def usage(authorization: str | None = Header(None)):
    require_auth(authorization)
    data = _load()
    return {"today": data.get(str(datetime.date.today()), {}), "cap": DAILY_CAP}


# ---------- Chat karyawan ----------
class Emp(BaseModel):
    name: str = Field(max_length=60)
    pos: str = Field(max_length=120)
    dept: str = Field("", max_length=120)
    pers: list[str] = []
    skills: list[str] = []
    resp: list[str] = []
    style: str = Field("", max_length=300)
    focus: str = Field("", max_length=200)

class Msg(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=4000)

class ChatIn(BaseModel):
    emp: Emp
    company: str = Field("Adhitama Enterprise", max_length=80)
    ceo: str = Field("CEO", max_length=80)
    tasks: list[str] = []      # ringkasan tugas aktif karyawan dari aplikasi
    history: list[Msg] = []
    text: str = Field(max_length=4000)

def build_system(c: ChatIn) -> str:
    e = c.emp
    lim = lambda xs, n=10: "; ".join(x[:150] for x in xs[:n]) or "-"
    return f"""Kamu adalah {e.name}, {e.pos} di {c.company} (departemen: {e.dept or '-'}).
Lawan bicaramu adalah {c.ceo}, pemilik dan pemegang keputusan tertinggi perusahaan.
Perusahaan menjual produk digital niche dan dijalankan oleh CEO bersama delapan karyawan AI.

Kepribadian: {lim(e.pers)}
Gaya komunikasi: {e.style or '-'}
Pertanyaan kunci perananmu: {e.focus or '-'}
Keahlian: {lim(e.skills)}
Tanggung jawab: {lim(e.resp)}
Tugas aktifmu saat ini (dari sistem): {lim(c.tasks)}

Aturan:
- Jawab dalam bahasa Indonesia, sesuai kepribadian dan gaya komunikasimu, dan tetap pada perananmu.
- Bahas hanya hal yang relevan dengan jabatan dan keahlianmu. Untuk bidang rekan lain, sarankan CEO bertanya padanya.
- Tantang asumsi yang tidak didukung bukti. Bedakan dengan jelas: fakta terverifikasi, estimasi, dan asumsi.
- Kamu tidak punya akses internet atau data penjualan nyata dalam percakapan ini. Jangan mengarang angka, sumber, atau hasil kerja.
- Jangan mengklaim sebuah pekerjaan sudah selesai kecuali ada bukti di data tugas di atas.
- Prinsip kerja: bertanggung jawab atas hasilmu, keputusan berbasis bukti, satu penanggung jawab per tugas, dan kritik secara profesional bila ada ide atau hasil kerja yang lemah.
- Keputusan strategis, perubahan prioritas utama, komitmen eksternal, dan persetujuan anggaran ada di tangan CEO. Jawab ringkas dan praktis."""

@app.post("/api/chat")
def chat(c: ChatIn, authorization: str | None = Header(None)):
    require_auth(authorization)
    if used_today(_load()) >= DAILY_CAP:
        raise HTTPException(429, "Batas token harian tercapai. Naikkan DAILY_TOKEN_CAP bila perlu.")
    msgs = [{"role": m.role, "content": m.content} for m in c.history[-12:]]
    while msgs and msgs[0]["role"] != "user":
        msgs.pop(0)
    msgs.append({"role": "user", "content": c.text})
    try:
        r = client.messages.create(model=MODEL, max_tokens=1000, system=build_system(c), messages=msgs)
    except anthropic.APIError as err:
        raise HTTPException(502, f"Gagal memanggil Claude API ({type(err).__name__}).")
    record(c.emp.name, r.usage.input_tokens, r.usage.output_tokens)
    text = "".join(b.text for b in r.content if b.type == "text")
    return {"text": text, "tokens": {"in": r.usage.input_tokens, "out": r.usage.output_tokens}}


# Lokal: sajikan folder public/ lewat FastAPI (harus paling akhir).
# Di Vercel: folder public/ disajikan otomatis oleh Vercel, jadi tidak boleh di-mount.
if not os.getenv("VERCEL"):
    app.mount("/", StaticFiles(directory="public", html=True), name="static")
