# Screenshots

Simpan bukti screenshot dari Wireshark di sini. Saran nama file:

| File | Isi |
|---|---|
| `01_protocol_hierarchy.png` | Statistics → Protocol Hierarchy |
| `02_tcp_handshake.png` | SYN → SYN-ACK → ACK (filter `tcp.flags.syn==1`) |
| `03_dns_query.png` | Detail satu DNS query & response |
| `04_https_sni.png` | TLS Client Hello dengan Server Name |
| `05_http_request.png` | HTTP GET yang isinya terbaca |
| `06_port_scan.png` | Banyak SYN dari satu IP (sampel lab) |
| `07_beaconing_io_graph.png` | Statistics → I/O Graph, pola teratur |
| `08_dns_tunneling.png` | Query TXT dengan subdomain panjang |

Tip: sebelum screenshot capture pribadi, sembunyikan atau blur IP publik dan nama perangkat.
