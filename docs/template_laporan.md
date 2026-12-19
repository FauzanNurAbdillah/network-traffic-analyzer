# Laporan Analisis Jaringan — [Judul]

**Nama:** Noviriana Nurrisa Lestari
**Tanggal capture:** [tanggal]
**File:** `pcap/[nama_file].pcapng`

---

## 1. Ringkasan
[1 paragraf: apa yang di-capture, berapa lama, temuan utama apa.]

## 2. Tujuan & Lingkup
- Tujuan: mengidentifikasi protokol, menganalisis DNS, dan menemukan koneksi mencurigakan.
- Jaringan: [Wi-Fi rumah / hotspot HP]
- Durasi capture: [x menit]
- Perangkat: [laptop, OS]

## 3. Tools & Metode
- Wireshark versi [x.x]
- `analyzer/analyze.py` untuk analisis otomatis
- Filter utama: lihat `docs/wireshark_filters.md`

## 4. Identifikasi Protokol
![Protocol Hierarchy](../screenshots/01_protocol_hierarchy.png)

| Protokol | Jumlah paket | % | Keterangan |
|---|---|---|---|
| TCP | | | |
| UDP | | | |
| DNS | | | |
| HTTP | | | |
| HTTPS (TLS) | | | |

**TCP 3-way handshake** (paket No. [x], [y], [z]):
![Handshake](../screenshots/02_tcp_handshake.png)

**Pengamatan:** [misal: sebagian besar traffic sudah HTTPS; hanya neverssl.com yang HTTP]

## 5. Analisis DNS
| Item | Nilai |
|---|---|
| Total query | |
| Domain teratas | |
| Rata-rata waktu respons | |
| Jumlah NXDOMAIN | |

**Pengamatan:** [misal: domain iklan/tracker yang sering muncul, DNS server yang dipakai]

## 6. Koneksi Mencurigakan (Sampel Lab)
| No | Jenis | Sumber → Tujuan | Bukti (No. paket) | Tingkat | Rekomendasi |
|---|---|---|---|---|---|
| 1 | | | | | |

Untuk setiap temuan, sertakan screenshot dan filter yang dipakai.

## 7. Kesimpulan
[2–3 kalimat]

## 8. Lampiran
- `pcap/[nama_file].pcapng`
- `reports/[nama_file]/laporan.md` (hasil otomatis)
