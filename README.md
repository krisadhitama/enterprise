# Adhitama Enterprise - Backend

1. Salin `.env.example` menjadi `.env`, lalu isi ANTHROPIC_API_KEY, CEO_PASSWORD, dan APP_SECRET.
   Jangan pernah membagikan atau meng-upload file `.env`.
2. Jalankan:
   python -m venv .venv
   source .venv/bin/activate        (Windows: .venv\Scripts\activate)
   pip install -r requirements.txt
   uvicorn main:app --env-file .env --port 8000
3. Buka http://localhost:8000/api/health  -> harus menampilkan {"ok":true,...}

Tes chat lewat terminal:
   curl -s -X POST localhost:8000/api/login -H 'content-type: application/json' -d '{"password":"KATA_SANDI_ANDA"}'
   (salin token, lalu)
   curl -s -X POST localhost:8000/api/chat -H 'content-type: application/json' -H 'authorization: Bearer TOKEN' \
     -d '{"emp":{"name":"Victoria","pos":"Head of Market Intelligence","pers":["Analitis","Skeptis"],"skills":["Riset pasar"]},"text":"Apa risiko terbesar memilih niche tanpa data permintaan?"}'

Catatan: login masih satu akun CEO. Tampilan (static/index.html) belum terhubung ke /api/chat; itu langkah berikutnya.
