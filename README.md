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

Catatan: login masih satu akun CEO. Tampilan (public/index.html) belum terhubung ke /api/chat; itu langkah berikutnya.

## Deploy ke Vercel
- Letakkan main.py, requirements.txt, dan folder public/ di ROOT repository (bukan di dalam subfolder).
- Isi ANTHROPIC_API_KEY, CEO_PASSWORD, APP_SECRET, MODEL, DAILY_TOKEN_CAP di Vercel > Project > Settings > Environment Variables, lalu Redeploy.
- Jangan upload file .env ke Git.
- Cek https://NAMA-ANDA.vercel.app/api/health

## Database (Neon Postgres)
- Vercel > Project > Storage (Marketplace) > Neon > Install > pilih paket > buat database > sambungkan ke project (Production) > Redeploy.
- Integrasi menyuntikkan DATABASE_URL otomatis. Tabel dibuat sendiri saat pertama dipakai.
- Setelah login, aplikasi memuat dan menyimpan seluruh data (tugas, proyek, chat, laporan, pengaturan) ke database.

## Pencarian web (Tavily)
- Isi kunci dari Pengaturan > Pencarian web, atau lewat variabel TAVILY_API_KEY. Kunci dari Pengaturan disimpan terenkripsi (kunci enkripsi diturunkan dari APP_SECRET); jika APP_SECRET diganti, simpan ulang kunci Tavily.
- DAILY_SEARCH_CAP membatasi pencarian per hari.

## Pengerjaan tugas oleh AI
- POST /api/work menjalankan satu langkah (task/plan/review/merge). Orkestrasi berjalan di browser, satu permintaan per langkah, sehingga tiap permintaan tetap di bawah batas waktu fungsi.

## Produk
- Menu Produk menyimpan produk (dokumen, spreadsheet, SVG) beserta versi dan status di database aplikasi. POST /api/export membuat .docx, .pdf, dan .xlsx saat diunduh; .md dan .svg dibuat di browser.

## Google Drive
- Buat OAuth client (Web application) di Google Cloud, isi Authorized redirect URI dengan https://DOMAIN-ANDA/api/gdrive/callback, lalu isi Client ID/secret di Pengaturan > Google Drive dan klik Hubungkan.
- Ubah status publikasi consent screen menjadi In production, jika tidak refresh token kedaluwarsa tiap 7 hari.
- Izin yang diminta hanya drive.file (hanya file yang dibuat aplikasi ini).
