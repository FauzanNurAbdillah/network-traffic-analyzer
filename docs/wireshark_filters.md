# Cheat Sheet Filter Wireshark

## Protokol dasar
| Tujuan | Filter |
|---|---|
| Semua TCP | `tcp` |
| Semua UDP | `udp` |
| DNS | `dns` |
| HTTP | `http` |
| HTTPS (TLS) | `tls` |
| HTTPS via UDP (QUIC) | `quic` atau `udp.port==443` |
| Ping | `icmp` |

## TCP
| Tujuan | Filter |
|---|---|
| Awal koneksi (SYN) | `tcp.flags.syn==1 && tcp.flags.ack==0` |
| Balasan SYN-ACK | `tcp.flags.syn==1 && tcp.flags.ack==1` |
| Koneksi ditolak (RST) | `tcp.flags.reset==1` |
| Retransmisi (jaringan lambat) | `tcp.analysis.retransmission` |

## DNS
| Tujuan | Filter |
|---|---|
| Hanya query | `dns.flags.response==0` |
| Hanya jawaban | `dns.flags.response==1` |
| Domain tidak ditemukan | `dns.flags.rcode==3` |
| Query TXT | `dns.qry.type==16` |
| Domain tertentu | `dns.qry.name contains "google"` |
| Jawaban lambat (> 100 ms) | `dns.time > 0.1` |

## Web
| Tujuan | Filter |
|---|---|
| Semua HTTP request | `http.request` |
| HTTP POST | `http.request.method=="POST"` |
| Nama situs HTTPS (SNI) | `tls.handshake.extensions_server_name` |
| Situs tertentu | `tls.handshake.extensions_server_name contains "youtube"` |

## Alamat & port
| Tujuan | Filter |
|---|---|
| Traffic dari/ke satu IP | `ip.addr==10.0.0.23` |
| Hanya dari IP itu | `ip.src==10.0.0.23` |
| Port tertentu | `tcp.port==8080` |
| Selain traffic web & DNS | `!(tcp.port==443 || tcp.port==80 || dns)` |
