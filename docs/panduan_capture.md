# Panduan Capture Traffic Sendiri

## 1. Install
- **Windows**: download Wireshark dari wireshark.org, centang **Npcap** saat install.
- **macOS**: install Wireshark, lalu jalankan juga installer **ChmodBPF** yang ada di paketnya.
- **Linux**: `sudo apt install wireshark`, pilih *Yes* agar user biasa boleh capture, lalu logout-login.

## 2. Capture
1. Buka Wireshark, pilih interface yang grafiknya bergerak (biasanya **Wi-Fi**).
2. Klik ikon sirip hiu biru (**Start**).
3. Lakukan aktivitas ini selama 5–10 menit:
   - Buka `http://neverssl.com` → menghasilkan **HTTP**
   - Buka beberapa situs HTTPS (google.com, youtube.com, github.com) → **HTTPS/TLS** dan **QUIC**
   - Di terminal: `nslookup telkomuniversity.ac.id` → **DNS**
   - Di terminal: `ping 8.8.8.8` → **ICMP**
4. Klik **Stop** (kotak merah).
5. **File → Save As** → simpan ke `pcap/capture_sendiri.pcapng`.

## 3. Analisis otomatis
```bash
python analyzer/analyze.py pcap/capture_sendiri.pcapng
```

## 4. Verifikasi manual di Wireshark
| Langkah | Menu / filter |
|---|---|
| Persentase protokol | Statistics → Protocol Hierarchy |
| Siapa bicara dengan siapa | Statistics → Conversations |
| Ringkasan DNS | Statistics → DNS |
| Pola traffic dari waktu ke waktu | Statistics → I/O Graph |
| Lihat satu koneksi utuh | klik kanan paket → Follow → TCP Stream |

## 5. Etika
- Capture hanya di jaringan milik sendiri (Wi-Fi rumah atau hotspot HP).
- Jangan upload capture pribadi apa adanya ke GitHub. Lihat `pcap/README.md` untuk cara memotongnya.
