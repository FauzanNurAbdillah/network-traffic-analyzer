"""
Generator traffic lab SINTETIS untuk latihan analisis.

File PCAP yang dihasilkan 100% buatan (tidak berisi malware asli dan tidak
berisi data pribadi), jadi aman diunggah ke GitHub.

Isi skenario:
  1. Traffic normal   : DNS, HTTPS (TLS), QUIC, HTTP, ping (ICMP), ARP
  2. Port scan        : 10.0.0.66 mengirim SYN ke banyak port milik 10.0.0.10
  3. Beaconing (C2)   : 10.0.0.23 mengirim HTTP POST tiap ~60 detik ke 203.0.113.50:8080
  4. DNS tunneling    : 10.0.0.23 mengirim query TXT dengan subdomain panjang & acak
  5. Domain acak (DGA): 10.0.0.23 mencoba banyak domain acak -> NXDOMAIN

Semua IP "luar" memakai rentang dokumentasi (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) sehingga tidak menunjuk ke server sungguhan.

Cara pakai:
    python lab/generate_lab_traffic.py
    python lab/generate_lab_traffic.py --output pcap/lab_sample.pcap --seed 7
"""

import argparse
import random
import string

from scapy.all import ARP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap
from scapy.layers.tls.all import TLS, TLS_Ext_ServerName, TLSClientHello, ServerName

GATEWAY = "10.0.0.1"          # router + DNS server lokal
LAPTOP = "10.0.0.15"          # perangkat "bersih"
INFECTED = "10.0.0.23"        # perangkat yang "terinfeksi" (skenario lab)
SCANNER = "10.0.0.66"         # penyerang di jaringan lokal
SERVER = "10.0.0.10"          # server lokal yang dipindai
C2_SERVER = "203.0.113.50"    # server C2 palsu

MAC = {
    GATEWAY: "02:00:00:00:00:01",
    LAPTOP: "02:00:00:00:00:15",
    INFECTED: "02:00:00:00:00:23",
    SCANNER: "02:00:00:00:00:66",
    SERVER: "02:00:00:00:00:10",
}

# Domain normal -> IP palsu (rentang dokumentasi)
NORMAL_SITES = {
    "www.google.com": "198.51.100.10",
    "www.youtube.com": "198.51.100.20",
    "telkomuniversity.ac.id": "198.51.100.30",
    "github.com": "198.51.100.40",
    "fonts.googleapis.com": "198.51.100.50",
    "www.instagram.com": "198.51.100.60",
}
HTTP_SITE = ("neverssl.com", "198.51.100.70")


class Builder:
    """Mengumpulkan paket beserta timestamp-nya."""

    def __init__(self, rng):
        self.rng = rng
        self.packets = []
        self.base_time = 1766102400.0  # 19 Des 2025 00:00 UTC (waktu fiktif)

    def eth(self, src_ip, dst_ip):
        src = MAC.get(src_ip, MAC[GATEWAY])
        dst = MAC.get(dst_ip, MAC[GATEWAY])
        return Ether(src=src, dst=dst)

    def add(self, pkt, t):
        pkt.time = self.base_time + t
        self.packets.append(pkt)

    def port(self):
        return self.rng.randint(49152, 65535)

    # ---------- blok bangunan ----------
    def dns(self, t, client, name, answer_ip=None, qtype="A", rcode=0, txt=None):
        sport = self.port()
        qid = self.rng.randint(0, 65535)
        q = (self.eth(client, GATEWAY) / IP(src=client, dst=GATEWAY)
             / UDP(sport=sport, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=name, qtype=qtype)))
        self.add(q, t)
        if rcode == 0 and answer_ip:
            an = DNSRR(rrname=name, type="A", ttl=300, rdata=answer_ip)
        elif rcode == 0 and txt is not None:
            an = DNSRR(rrname=name, type="TXT", ttl=0, rdata=txt)
        else:
            an = None
        r = (self.eth(GATEWAY, client) / IP(src=GATEWAY, dst=client)
             / UDP(sport=53, dport=sport)
             / DNS(id=qid, qr=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=name, qtype=qtype), an=an))
        self.add(r, t + self.rng.uniform(0.008, 0.045))
        return t + 0.05

    def tcp_session(self, t, client, server, dport, payloads_c2s=(), payloads_s2c=()):
        """3-way handshake + data + FIN. Mengembalikan waktu selesai."""
        sport = self.port()
        cseq, sseq = self.rng.randint(1, 2**31), self.rng.randint(1, 2**31)
        e_cs, e_sc = self.eth(client, server), self.eth(server, client)
        ip_cs, ip_sc = IP(src=client, dst=server), IP(src=server, dst=client)
        rtt = self.rng.uniform(0.01, 0.04)

        self.add(e_cs / ip_cs / TCP(sport=sport, dport=dport, flags="S", seq=cseq), t)
        t += rtt
        self.add(e_sc / ip_sc / TCP(sport=dport, dport=sport, flags="SA", seq=sseq, ack=cseq + 1), t)
        t += 0.001
        cseq += 1
        sseq += 1
        self.add(e_cs / ip_cs / TCP(sport=sport, dport=dport, flags="A", seq=cseq, ack=sseq), t)

        for i in range(max(len(payloads_c2s), len(payloads_s2c))):
            if i < len(payloads_c2s):
                data = payloads_c2s[i]
                t += 0.002
                self.add(e_cs / ip_cs / TCP(sport=sport, dport=dport, flags="PA", seq=cseq, ack=sseq) / Raw(data), t)
                cseq += len(data)
            if i < len(payloads_s2c):
                data = payloads_s2c[i]
                t += rtt
                self.add(e_sc / ip_sc / TCP(sport=dport, dport=sport, flags="PA", seq=sseq, ack=cseq) / Raw(data), t)
                sseq += len(data)
                t += 0.001
                self.add(e_cs / ip_cs / TCP(sport=sport, dport=dport, flags="A", seq=cseq, ack=sseq), t)

        t += 0.05
        self.add(e_cs / ip_cs / TCP(sport=sport, dport=dport, flags="FA", seq=cseq, ack=sseq), t)
        t += rtt
        self.add(e_sc / ip_sc / TCP(sport=dport, dport=sport, flags="FA", seq=sseq, ack=cseq + 1), t)
        t += 0.001
        self.add(e_cs / ip_cs / TCP(sport=sport, dport=dport, flags="A", seq=cseq + 1, ack=sseq + 1), t)
        return t

    def https(self, t, client, sni, ip):
        hello = bytes(TLS(msg=[TLSClientHello(ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=sni.encode())])])]))
        # "Server Hello + data terenkripsi" disimulasikan sebagai TLS record 0x16 / 0x17
        server_hello = b"\x16\x03\x03\x00\x31" + bytes(self.rng.getrandbits(8) for _ in range(0x31))
        app_data = b"\x17\x03\x03\x02\x00" + bytes(self.rng.getrandbits(8) for _ in range(0x200))
        client_data = b"\x17\x03\x03\x00\x80" + bytes(self.rng.getrandbits(8) for _ in range(0x80))
        return self.tcp_session(t, client, ip, 443, [hello, client_data], [server_hello, app_data, app_data])

    def quic(self, t, client, ip, n=6):
        sport = self.port()
        for i in range(n):
            payload = bytes([0xC3 if i == 0 else 0x43]) + bytes(self.rng.getrandbits(8) for _ in range(300))
            self.add(self.eth(client, ip) / IP(src=client, dst=ip) / UDP(sport=sport, dport=443) / Raw(payload), t)
            t += 0.015
            self.add(self.eth(ip, client) / IP(src=ip, dst=client) / UDP(sport=443, dport=sport) / Raw(payload[::-1]), t)
            t += 0.015
        return t

    def ping(self, t, client, dst, n=4):
        for i in range(n):
            self.add(self.eth(client, dst) / IP(src=client, dst=dst) / ICMP(type=8, id=1, seq=i + 1) / Raw(b"abcdefgh" * 4), t)
            self.add(self.eth(dst, client) / IP(src=dst, dst=client) / ICMP(type=0, id=1, seq=i + 1) / Raw(b"abcdefgh" * 4), t + 0.02)
            t += 1.0
        return t


def random_label(rng, n, alphabet=string.ascii_lowercase + string.digits):
    return "".join(rng.choice(alphabet) for _ in range(n))


def build(seed=7):
    rng = random.Random(seed)
    b = Builder(rng)

    # ARP: laptop mencari MAC gateway
    b.add(Ether(src=MAC[LAPTOP], dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=LAPTOP, pdst=GATEWAY, hwsrc=MAC[LAPTOP]), 0.0)
    b.add(Ether(src=MAC[GATEWAY], dst=MAC[LAPTOP]) / ARP(op=2, psrc=GATEWAY, pdst=LAPTOP, hwsrc=MAC[GATEWAY], hwdst=MAC[LAPTOP]), 0.002)

    # ---------- 1. Traffic normal (laptop & perangkat terinfeksi juga browsing biasa) ----------
    t = 1.0
    for round_ in range(3):
        for client in (LAPTOP, INFECTED):
            for name, ip in NORMAL_SITES.items():
                t = b.dns(t, client, name, answer_ip=ip)
                t = b.https(t, client, name, ip)
                t += rng.uniform(0.5, 4.0)
        t = b.dns(t, LAPTOP, "www.youtube.com", answer_ip=NORMAL_SITES["www.youtube.com"])
        t = b.quic(t, LAPTOP, NORMAL_SITES["www.youtube.com"])
        t += 20

    # HTTP biasa (tidak terenkripsi)
    name, ip = HTTP_SITE
    t = b.dns(t, LAPTOP, name, answer_ip=ip)
    req = (f"GET / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
           "Chrome/131.0 Safari/537.36\r\nAccept: text/html\r\n\r\n").encode()
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 44\r\n\r\n<html><body>NeverSSL lab copy</body></html>"
    t = b.tcp_session(t, LAPTOP, ip, 80, [req], [resp])

    # Ping ke DNS publik (IP dokumentasi)
    t = b.ping(t + 2, LAPTOP, "192.0.2.53")

    # ---------- 2. Port scan ----------
    t_scan = 120.0
    ports = list(range(1, 1025))
    rng.shuffle(ports)
    open_ports = {22, 80, 443}
    for i, p in enumerate(ports[:300] + [22, 80, 443]):
        ts = t_scan + i * 0.004
        sport = rng.randint(40000, 60000)
        b.add(b.eth(SCANNER, SERVER) / IP(src=SCANNER, dst=SERVER) / TCP(sport=sport, dport=p, flags="S", seq=1000), ts)
        if p in open_ports:
            b.add(b.eth(SERVER, SCANNER) / IP(src=SERVER, dst=SCANNER) / TCP(sport=p, dport=sport, flags="SA", seq=5000, ack=1001), ts + 0.001)
            b.add(b.eth(SCANNER, SERVER) / IP(src=SCANNER, dst=SERVER) / TCP(sport=sport, dport=p, flags="R", seq=1001), ts + 0.002)
        else:
            b.add(b.eth(SERVER, SCANNER) / IP(src=SERVER, dst=SCANNER) / TCP(sport=p, dport=sport, flags="RA", seq=0, ack=1001), ts + 0.001)

    # ---------- 3. Beaconing ke C2 ----------
    t_beacon = 30.0
    for i in range(15):
        tb = t_beacon + i * 60 + rng.uniform(-1.0, 1.0)
        body = f"id=PC-23&seq={i}&data={random_label(rng, 24)}".encode()
        req = (f"POST /gate.php HTTP/1.1\r\nHost: {C2_SERVER}:8080\r\nUser-Agent: Mozilla/4.0 (compatible; MSIE 6.0)\r\n"
               f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nWAIT"
        b.tcp_session(tb, INFECTED, C2_SERVER, 8080, [req], [resp])

    # ---------- 4. DNS tunneling ----------
    t_tun = 400.0
    for i in range(40):
        chunk = random_label(rng, 48, "0123456789abcdef")
        name = f"{chunk}.{i:03d}.data.exfil-lab.test"
        b.dns(t_tun + i * 0.7, INFECTED, name, qtype="TXT", txt=random_label(rng, 16))

    # ---------- 5. Domain acak (DGA) -> NXDOMAIN ----------
    t_dga = 600.0
    for i in range(35):
        name = random_label(rng, rng.randint(12, 20), string.ascii_lowercase) + rng.choice([".xyz", ".top", ".info"])
        b.dns(t_dga + i * 0.3, INFECTED, name, rcode=3)

    b.packets.sort(key=lambda p: p.time)
    return b.packets


def main():
    ap = argparse.ArgumentParser(description="Buat PCAP lab sintetis untuk latihan analisis traffic.")
    ap.add_argument("--output", default="pcap/lab_sample.pcap")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    pkts = build(args.seed)
    wrpcap(args.output, pkts)
    print(f"[OK] {len(pkts)} paket ditulis ke {args.output}")


if __name__ == "__main__":
    main()
