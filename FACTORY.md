# FACTORY.md - Exposure (Dark Factory)

## Seat

- Supervisor (@chaerani877/supervisor): baca spek, delegasikan ke Builder, perintahkan Verifier cek isolated.
- Builder (@chaerani877/builder): implementasi Go di /home/codespace/exposure-run.
- Verifier (@chaerani877/verifier): harness -mode isolated tiap stage.

## Desain

- Go + Dockerfile (COPY go.mod *.go). RUN.md tiap stage berisi perintah build/run.
- Versi per ekosistem di versions.go: parseVersionEco dan cmpVersionEco, agar perbandingan mengikuti aturan tiap ekosistem (plain, wren, heron, crane).
- Harness: python3 -m harness run --track exposure --stage N; --mode isolated untuk cek akhir.

## Yang dicoba dan gagal

- Dockerfile awal hanya menyalin main.go; versions.go tidak ikut ke image. Diperbaiki ke COPY go.mod *.go.
- compareVersion tidak terdefinisi; diganti cmpVersionEco di containsEco.
- pytest hilang dari Python harness; diinstal pytest 9.2.0.
- playwright hilang; diinstal beserta Chromium Headless Shell.
- Kunci Gemini 1, 2, 3, 5, 6, 7, 8, 10 habis (429, 20/20). Kunci 9 kena 503 overload, bukan 429.
- Pembuatan kunci baru diblokir batas project AI Studio. Hapus project key8 (23:04 WIB) tidak membebaskan kuota (pending 30 hari).
- Push GitHub 403: token Codespace repo-scoped, hanya untuk repo starfield-buildathon-2026.

## Waktu dan biaya terukur

- Toy stage 4: LOLOS 19:52:05 WIB 21 Des 2026.
- Exposure stage 1: lolos host 20:27:20 WIB, isolated 20:31:46 WIB 21 Des 2026.
- Exposure stage 2: 2 lolos, 10 gagal (run 22:28 WIB).
- Kunci 11 aktif sejak 22:36 WIB; kunci 9 cadangan.
