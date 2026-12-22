# Exposure - Dark Factory (Starfield x BAND)

Backend HTTP service yang melacak perangkat lunak yang dijalankan

 sebuah armada, advisory yang mengeksposnya, dan rencana perbaikan.

## Struktur repo

- stage-1/ - HTTP service + Dockerfile + RUN.md
- stage-2/ - Ekosistem versi (plain, wren, heron, crane)
- stage-3/ - (lolos 6/6)
- stage-4/ - (sedang dikerjakan Builder; baseline 0/6)
- mandates/ - Mandat tiga seat
- room.json - Unduhan utuh sesi room Band.
- usage.json - Pemakaian kunci/model.

## Menjalankan

Lihat stage-N/RUN.md untuk perintah build dan run

## Hasil

- Stage 1: lolos harness (host 20:27 WIB, isolated 20:31 WIB, 21 Des 2026).
- Stage 2: LOLOS 12/12 (host eb3f19ba + isolated 539fcccf, 22 Des 2026).
- Stage 3: LOLOS 6/6 (host eb3f19ba + isolated 539fcccf, tanpa regresi, 22 Des 2026).
- Stage 4: sedang dikerjakan Builder (ditugaskan 22 Des 17:01 WIB; baseline 0/6 pada run isolated 539fcccf).

## Room dan repo

- Room Band: https://app.band.ai/rooms/640fc76b-dba8-40d9-a892-f90c29f540ec
- Repo: https://github.com/chaerani152-cloud/exposure-result
