# Folder PCAP

| File | Keterangan | Ikut ke GitHub? |
|---|---|---|
| `lab_sample.pcap` | Traffic lab sintetis (port scan, beaconing, DNS tunneling, DGA) | Ya |
| `capture_sendiri.pcapng` | Capture jaringan milik sendiri | Tidak (diabaikan `.gitignore`) |

Simpan hasil capture Wireshark kamu di folder ini, lalu jalankan:

```bash
python analyzer/analyze.py pcap/capture_sendiri.pcapng
```

Kalau ingin tetap menyertakan capture sendiri di GitHub, potong dulu bagian yang aman, misalnya:

```bash
editcap -A "2026-12-20 10:00:00" -B "2026-12-20 10:05:00" capture_sendiri.pcapng capture_potong.pcapng
git add -f pcap/capture_potong.pcapng
```
