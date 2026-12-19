# Laporan Analisis Jaringan — `lab_sample`

> Dibuat otomatis oleh `analyzer/analyze.py` pada 19-12-2026 22:01. Verifikasi tiap temuan di Wireshark memakai filter yang tercantum.

## 1. Ringkasan

| Item | Nilai |
|---|---|
| File | `lab_sample.pcap` |
| Mulai capture | 19-12-2025 00:00:00 UTC |
| Durasi | 14.5 menit (869 detik) |
| Total paket | 1,535 |
| Total data | 156.6 KB |
| DNS query | 115 |
| HTTP request | 16 |
| Situs HTTPS (SNI) | 6 nama unik |
| Temuan mencurigakan | 5 (Tinggi: 3, Sedang: 2, Rendah: 0) |

**Kesimpulan singkat:** Port scan dari `10.0.0.66`; Beaconing (indikasi C2) dari `10.0.0.23`; DNS tunneling dari `10.0.0.23`.

![Timeline](charts/timeline.png)

## 2. Identifikasi Protokol

![Protokol](charts/protokol.png)

| Protokol | Paket | % | Filter Wireshark | Contoh No. | Penjelasan |
|---|---|---|---|---|---|
| TCP (lainnya) | 1,047 | 68.2% | `tcp && !tls && !http` | 5 | Paket kontrol TCP (SYN, ACK, FIN, RST) dan TCP tanpa protokol yang dikenali. |
| DNS | 230 | 15.0% | `dns` | 3 | Menerjemahkan nama domain menjadi alamat IP. |
| HTTPS (TLS) | 180 | 11.7% | `tls` | 8 | Web terenkripsi. Isi tidak terbaca, tapi nama situs terlihat di SNI. |
| QUIC (HTTPS/UDP) | 36 | 2.3% | `quic` / `udp.port==443` | 197 | HTTPS versi baru (HTTP/3), dipakai Google/YouTube. |
| HTTP | 32 | 2.1% | `http` | 212 | Web tanpa enkripsi. Isi request bisa dibaca siapa saja di jaringan. |
| ICMP | 8 | 0.5% | `icmp` | 1270 | Ping dan pesan error jaringan. |
| ARP | 2 | 0.1% | `arp` | 1 | Mencari alamat MAC dari alamat IP di jaringan lokal. |

Lapisan transport: TCP 1,259 paket, UDP 266 paket, ICMP 8 paket.

Catatan: DNS dan QUIC berjalan di atas UDP; HTTP dan HTTPS berjalan di atas TCP.

### Situs HTTPS yang terdeteksi (TLS SNI)

| Nama situs (SNI) | Jumlah koneksi |
|---|---|
| www.google.com | 6 |
| www.youtube.com | 6 |
| telkomuniversity.ac.id | 6 |
| github.com | 6 |
| fonts.googleapis.com | 6 |
| www.instagram.com | 6 |

Filter: `tls.handshake.extensions_server_name`

### HTTP request (tidak terenkripsi)

| No. | Klien | Metode | Host | URI | User-Agent |
|---|---|---|---|---|---|
| 212 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 427 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1255 | 10.0.0.15 | GET | neverssl.com | / | Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chr |
| 1264 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1281 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1290 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1299 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1308 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1397 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1406 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1415 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1494 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1503 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1512 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |
| 1521 | 10.0.0.23 | POST | 203.0.113.50:8080 | /gate.php | Mozilla/4.0 (compatible; MSIE 6.0) |

## 3. Analisis DNS Request

![DNS](charts/dns_top_domain.png)

| Item | Nilai |
|---|---|
| Total query | 115 |
| Nama domain unik | 82 |
| Tipe query | A: 75, TXT: 40 |
| Status jawaban | NOERROR: 80, NXDOMAIN: 35 |
| Waktu respons rata-rata | 26.8 ms |
| Waktu respons terlama | 44.7 ms |

**Filter yang dipakai:** `dns.flags.response==0` (query), `dns.flags.rcode==3` (NXDOMAIN), `dns.qry.type==16` (TXT)

Detail semua query ada di `dns_queries.csv`.

## 4. Koneksi Mencurigakan

### 4.1 Port scan — tingkat **Tinggi**

|  |  |
|---|---|
| Sumber | `10.0.0.66` |
| Tujuan | `10.0.0.10` |
| Bukti | SYN ke 301 port berbeda; 298 balasan RST (port tertutup); port terbuka: [22, 80, 443] |
| Contoh No. paket | 593, 595, 597, 599, 601 |
| Filter Wireshark | `ip.src==10.0.0.66 && ip.dst==10.0.0.10 && tcp.flags.syn==1 && tcp.flags.ack==0` |
| Rekomendasi | Cek perangkat 10.0.0.66. Blokir atau isolasi jika tidak dikenal; tutup port [22, 80, 443] jika tidak dipakai. |

### 4.2 Beaconing (indikasi C2) — tingkat **Tinggi**

|  |  |
|---|---|
| Sumber | `10.0.0.23` |
| Tujuan | `203.0.113.50:8080` |
| Bukti | 15 koneksi dengan jeda rata-rata 59.9 detik (variasi 1.6%) — sangat teratur seperti mesin |
| Contoh No. paket | 209, 424, 1261, 1278, 1287 |
| Filter Wireshark | `ip.dst==203.0.113.50 && tcp.dstport==8080 && tcp.flags.syn==1` |
| Rekomendasi | Isolasi 10.0.0.23, scan antivirus, dan cek reputasi 203.0.113.50 di VirusTotal/AbuseIPDB. |

### 4.3 DNS tunneling — tingkat **Tinggi**

|  |  |
|---|---|
| Sumber | `10.0.0.23` |
| Tujuan | `exfil-lab.test` |
| Bukti | 40 subdomain unik, rata-rata panjang nama 72 karakter, 40 query TXT. Contoh: 9eda393cd905ac524161f67fc5426d67580eb991090c06ff.000.data.exfil-lab.te |
| Contoh No. paket | 1314, 1316, 1318, 1320, 1322 |
| Filter Wireshark | `dns.qry.name contains "exfil-lab.test"` |
| Rekomendasi | Blokir domain exfil-lab.test di DNS/firewall dan periksa proses di 10.0.0.23 yang membuat query ini. |

### 4.4 Banyak NXDOMAIN (indikasi DGA) — tingkat **Sedang**

|  |  |
|---|---|
| Sumber | `10.0.0.23` |
| Tujuan | `DNS server` |
| Bukti | 35 domain tidak ditemukan. Contoh: kkgkpbthqlzdvjlnmdzh.top, rloudoekhmokjzlyokzx.top, vcadktnbbuhvblpkkze.xyz |
| Contoh No. paket | 1421, 1423, 1425, 1427, 1429 |
| Filter Wireshark | `ip.addr==10.0.0.23 && dns.flags.rcode==3` |
| Rekomendasi | Domain acak beruntun biasa dipakai malware untuk mencari server C2. Periksa 10.0.0.23. |

### 4.5 HTTP mencurigakan — tingkat **Sedang**

|  |  |
|---|---|
| Sumber | `10.0.0.23` |
| Tujuan | `203.0.113.50:8080` |
| Bukti | 15 request POST /gate.php; Host berupa IP langsung (tanpa nama domain); User-Agent tidak wajar: 'Mozilla/4.0 (compatible; MSIE 6.0)' |
| Contoh No. paket | 212, 427, 1264, 1281, 1290 |
| Filter Wireshark | `ip.dst==203.0.113.50 && http.request` |
| Rekomendasi | Traffic tanpa enkripsi ke IP langsung dengan User-Agent kuno adalah pola khas malware. |

## 5. Percakapan Terbesar

| IP A | IP B | Protokol | Paket | Data |
|---|---|---|---|---|
| 10.0.0.10 | 10.0.0.66 | TCP (lainnya) | 611 | 32.2 KB |
| 10.0.0.1 | 10.0.0.23 | DNS | 186 | 23.0 KB |
| 10.0.0.15 | 198.51.100.20 | QUIC (HTTPS/UDP), TCP (lainnya), HTTPS (TLS) | 78 | 18.1 KB |
| 10.0.0.23 | 203.0.113.50 | TCP (lainnya), HTTP | 135 | 10.9 KB |
| 10.0.0.15 | 198.51.100.30 | TCP (lainnya), HTTPS (TLS) | 42 | 6.1 KB |
| 10.0.0.23 | 198.51.100.30 | TCP (lainnya), HTTPS (TLS) | 42 | 6.1 KB |
| 10.0.0.15 | 198.51.100.50 | TCP (lainnya), HTTPS (TLS) | 42 | 6.1 KB |
| 10.0.0.23 | 198.51.100.50 | TCP (lainnya), HTTPS (TLS) | 42 | 6.1 KB |
| 10.0.0.15 | 198.51.100.60 | TCP (lainnya), HTTPS (TLS) | 42 | 6.1 KB |
| 10.0.0.23 | 198.51.100.60 | TCP (lainnya), HTTPS (TLS) | 42 | 6.1 KB |

Data lengkap: `conversations.csv`. Di Wireshark: **Statistics → Conversations**.

## 6. Batasan

- Deteksi memakai aturan sederhana (ambang batas), jadi bisa ada *false positive* dan *false negative*.
- Isi HTTPS terenkripsi sehingga tidak dianalisis; yang terlihat hanya metadata (IP, port, SNI, ukuran, waktu).
- Setiap temuan sebaiknya diverifikasi manual di Wireshark.
