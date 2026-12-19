# Network Traffic Analyzer

Proyek analisis lalu lintas jaringan memakai **Wireshark** dan **Python (Scapy)**.
Proyek ini menangkap traffic, mengidentifikasi protokol (TCP, UDP, DNS, HTTP, HTTPS),
menganalisis DNS request, dan mendeteksi koneksi mencurigakan secara otomatis.

> Project 01 · Level: Beginner · Estimasi: 3–5 hari

![Volume traffic](reports/lab_sample/charts/timeline.png)

---

## Isi Repository

```
network-traffic-analyzer/
├── analyzer/
│   └── analyze.py              # skrip analisis otomatis -> laporan + grafik + CSV
├── lab/
│   └── generate_lab_traffic.py # pembuat traffic lab sintetis (aman, tanpa malware asli)
├── pcap/
│   └── lab_sample.pcap         # sampel traffic lab
├── reports/
│   └── lab_sample/             # contoh hasil analisis
│       ├── laporan.md
│       ├── charts/*.png
│       ├── dns_queries.csv
│       ├── conversations.csv
│       └── temuan_mencurigakan.csv
├── docs/
│   ├── panduan_capture.md      # cara capture traffic sendiri di Wireshark
│   ├── wireshark_filters.md    # daftar filter yang dipakai
│   └── template_laporan.md     # template laporan analisis manual
└── screenshots/                # bukti screenshot dari Wireshark
```

## Hasil Analisis Sampel Lab

Hasil lengkap ada di **[reports/lab_sample/laporan.md](reports/lab_sample/laporan.md)**.

| Tingkat | Temuan | Sumber → Tujuan |
|---|---|---|
| 🔴 Tinggi | Port scan (301 port) | `10.0.0.66` → `10.0.0.10` |
| 🔴 Tinggi | Beaconing ke server C2 tiap ±60 detik | `10.0.0.23` → `203.0.113.50:8080` |
| 🔴 Tinggi | DNS tunneling (40 subdomain acak, query TXT) | `10.0.0.23` → `exfil-lab.test` |
| 🟠 Sedang | 35 NXDOMAIN beruntun (indikasi DGA) | `10.0.0.23` → DNS server |
| 🟠 Sedang | HTTP POST ke IP langsung, User-Agent kuno | `10.0.0.23` → `203.0.113.50:8080` |

<p>
  <img src="reports/lab_sample/charts/protokol.png" width="49%">
  <img src="reports/lab_sample/charts/dns_top_domain.png" width="49%">
</p>

## Cara Menjalankan

**1. Install Python 3.9+ lalu install library**
```bash
pip install -r requirements.txt
```

**2. Analisis sampel lab**
```bash
python analyzer/analyze.py pcap/lab_sample.pcap
```

**3. Analisis capture milik sendiri**
Simpan hasil capture Wireshark ke folder `pcap/`, lalu:
```bash
python analyzer/analyze.py pcap/capture_sendiri.pcapng
```
Laporan muncul di `reports/capture_sendiri/laporan.md`.

**4. (Opsional) Buat ulang sampel lab**
```bash
python lab/generate_lab_traffic.py --output pcap/lab_sample.pcap
```

## Apa yang Dideteksi

| Deteksi | Logika sederhana | Filter Wireshark untuk verifikasi |
|---|---|---|
| Port scan | Satu IP mengirim SYN ke ≥ 20 port berbeda di satu host | `tcp.flags.syn==1 && tcp.flags.ack==0` |
| Beaconing | ≥ 5 koneksi ke tujuan sama dengan jeda sangat teratur (variasi ≤ 15%) | `ip.dst==<IP> && tcp.flags.syn==1` |
| DNS tunneling | ≥ 10 subdomain unik yang panjang / acak (entropi tinggi) | `dns.qry.name contains "<domain>"` |
| DGA | ≥ 10 NXDOMAIN dari satu klien | `dns.flags.rcode==3` |
| HTTP mencurigakan | Host berupa IP langsung atau User-Agent kuno | `http.request` |
| Port tidak umum | Koneksi TCP berhasil ke port di luar daftar layanan umum | `tcp.port==<port>` |

Ambang batas bisa diubah di bagian atas `analyzer/analyze.py`.

## Metodologi

1. **Capture** traffic jaringan sendiri dengan Wireshark → [panduan](docs/panduan_capture.md)
2. **Identifikasi protokol** dengan display filter dan *Statistics → Protocol Hierarchy*
3. **Analisis DNS**: domain teratas, tipe query, NXDOMAIN, waktu respons
4. **Deteksi anomali** pada sampel lab memakai `analyze.py`, lalu verifikasi manual di Wireshark
5. **Laporan** hasil temuan beserta bukti nomor paket dan rekomendasi

## Catatan Etika & Privasi

- Capture hanya dilakukan di jaringan milik sendiri. Menyadap jaringan orang lain tanpa izin melanggar hukum (UU ITE).
- `lab_sample.pcap` adalah traffic **sintetis**: tidak berisi malware asli maupun data pribadi.
  Semua IP luar memakai rentang dokumentasi (RFC 5737) sehingga tidak menunjuk ke server sungguhan.
- Capture pribadi **tidak** di-upload secara default (lihat `.gitignore`), karena berisi riwayat situs dan IP rumah.

## Tools

Wireshark · Python · Scapy · Matplotlib

## Penulis

**Noviriana Nurrisa Lestari**, S1 Administrasi Bisnis, Telkom University
