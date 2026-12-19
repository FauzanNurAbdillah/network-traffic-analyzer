"""
Network Traffic Analyzer
========================
Membaca file PCAP/PCAPNG lalu membuat laporan analisis otomatis:

  1. Ringkasan capture (jumlah paket, durasi, ukuran)
  2. Identifikasi protokol: TCP, UDP, DNS, HTTP, HTTPS (TLS), QUIC, ICMP, ARP
  3. Analisis DNS request (domain teratas, tipe query, NXDOMAIN, waktu respons)
  4. Deteksi koneksi mencurigakan:
       - Port scan               - Beaconing (koneksi rutin ke server C2)
       - DNS tunneling           - Banyak NXDOMAIN (indikasi DGA)
       - HTTP ke IP langsung     - User-Agent kuno/aneh
       - Port tujuan tidak umum

Hasil: laporan Markdown + grafik PNG + file CSV.

Cara pakai:
    python analyzer/analyze.py pcap/lab_sample.pcap
    python analyzer/analyze.py pcap/capture_sendiri.pcapng --name capture_sendiri
"""

import argparse
import csv
import ipaddress
import json
import math
import os
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone

from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, IPv6, PcapReader, Raw

# ---------------------------------------------------------------------------
# Ambang batas deteksi (boleh diubah sesuai kebutuhan)
# ---------------------------------------------------------------------------
PORTSCAN_MIN_PORTS = 20          # satu IP menyentuh >= 20 port berbeda di satu host
BEACON_MIN_CONNECTIONS = 5       # minimal 5 koneksi ke tujuan yang sama
BEACON_MAX_CV = 0.15             # variasi jeda (stdev / rata-rata) <= 15% = sangat teratur
DNS_LONG_QNAME = 50              # nama domain lebih dari 50 karakter
DNS_HIGH_ENTROPY = 3.5           # label acak memiliki entropi tinggi
DNS_TUNNEL_MIN_UNIQUE = 10       # minimal 10 subdomain unik per domain induk
NXDOMAIN_MIN = 10                # >= 10 NXDOMAIN dari satu klien
COMMON_TCP_PORTS = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3389, 5228, 8443}
OLD_USER_AGENT_HINTS = ("MSIE 6.0", "MSIE 5.", "Windows NT 5.1", "curl/", "python-requests", "Wget/")
SECOND_LEVEL = {"co", "ac", "or", "go", "com", "net", "org", "sch", "web", "my", "gov", "edu"}

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ")

# Warna grafik (palet default dataviz: biru kategori-1, teks & grid netral)
BLUE = "#257de0"
TEXT = "#191919"
TEXT_2 = "#666666"
GRID = "#e6e6e6"


# ---------------------------------------------------------------------------
# Fungsi bantu
# ---------------------------------------------------------------------------
def entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def base_domain(name):
    parts = name.rstrip(".").lower().split(".")
    if len(parts) >= 3 and parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


def is_ip(text):
    try:
        ipaddress.ip_address(text.split(":")[0])
        return True
    except ValueError:
        return False


def parse_sni(payload):
    """Ambil Server Name Indication (nama situs) dari TLS ClientHello."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        i = 43                                   # lewati header record+handshake+versi+random
        i += 1 + payload[i]                      # session id
        i += 2 + int.from_bytes(payload[i:i + 2], "big")   # cipher suites
        i += 1 + payload[i]                      # compression
        end = i + 2 + int.from_bytes(payload[i:i + 2], "big")
        i += 2
        while i + 4 <= min(end, len(payload)):
            etype = int.from_bytes(payload[i:i + 2], "big")
            elen = int.from_bytes(payload[i + 2:i + 4], "big")
            if etype == 0:                       # server_name
                name_len = int.from_bytes(payload[i + 7:i + 9], "big")
                return payload[i + 9:i + 9 + name_len].decode(errors="replace")
            i += 4 + elen
    except (IndexError, ValueError):
        return None
    return None


def parse_http_request(payload):
    head = payload.split(b"\r\n\r\n", 1)[0].decode(errors="replace")
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return {
        "method": parts[0] if parts else "",
        "uri": parts[1] if len(parts) > 1 else "",
        "host": headers.get("host", ""),
        "user_agent": headers.get("user-agent", ""),
    }


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n:.1f} TB"


# ---------------------------------------------------------------------------
# Membaca PCAP
# ---------------------------------------------------------------------------
class Analysis:
    def __init__(self):
        self.total = 0
        self.skipped = 0
        self.total_bytes = 0
        self.first_ts = None
        self.last_ts = None
        self.proto = Counter()                    # protokol aplikasi (satu label per paket)
        self.transport = Counter()                # TCP / UDP / lainnya
        self.timeline = Counter()                 # paket per 10 detik
        self.example_frame = {}                   # contoh nomor paket per protokol
        self.conversations = defaultdict(lambda: {"packets": 0, "bytes": 0, "protocols": Counter()})
        self.dns_queries = []                     # dict per query
        self.dns_pending = {}                     # (client, sport, id) -> index query
        self.http_requests = []
        self.tls_sni = []
        self.syn_starts = defaultdict(list)       # (src, dst, dport) -> [(ts, frame)]
        self.scan_ports = defaultdict(set)        # (src, dst) -> set(dport)
        self.scan_frames = defaultdict(list)
        self.rst_count = Counter()                # (dst-of-scan, src) -> jumlah RST
        self.handshake_ok = defaultdict(set)      # (client, server) -> port yg balas SYN-ACK

    def feed(self, pkt, frame):
        ts = float(pkt.time)
        size = len(pkt)
        self.total += 1
        self.total_bytes += size
        self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
        self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)
        self.timeline[int(ts // 10) * 10] += 1

        try:
            label = self.classify(pkt, ts, frame)
        except Exception:  # paket rusak/aneh tidak boleh menghentikan seluruh analisis
            label = "Lainnya"
            self.skipped += 1
        self.proto[label] += 1
        self.example_frame.setdefault(label, frame)

        if pkt.haslayer(IP) or pkt.haslayer(IPv6):
            ipl = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6]
            a, b = sorted([ipl.src, ipl.dst])
            conv = self.conversations[(a, b)]
            conv["packets"] += 1
            conv["bytes"] += size
            conv["protocols"][label] += 1

    def classify(self, pkt, ts, frame):
        if pkt.haslayer(ARP):
            return "ARP"
        if not (pkt.haslayer(IP) or pkt.haslayer(IPv6)):
            return "Lainnya"
        ipl = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6]
        src, dst = ipl.src, ipl.dst

        if pkt.haslayer(ICMP):
            self.transport["ICMP"] += 1
            return "ICMP"

        if pkt.haslayer(TCP):
            self.transport["TCP"] += 1
            tcp = pkt[TCP]
            flags = int(tcp.flags)
            syn, ack, rst = flags & 0x02, flags & 0x10, flags & 0x04
            if syn and not ack:
                self.syn_starts[(src, dst, tcp.dport)].append((ts, frame))
                self.scan_ports[(src, dst)].add(tcp.dport)
                if len(self.scan_frames[(src, dst)]) < 5:
                    self.scan_frames[(src, dst)].append(frame)
            elif syn and ack:
                self.handshake_ok[(dst, src)].add(tcp.sport)
            if rst:
                self.rst_count[(src, dst)] += 1

            payload = bytes(tcp.payload) if tcp.payload else b""
            if pkt.haslayer(DNS):
                return self.handle_dns(pkt, src, dst, ts, frame, tcp.sport, tcp.dport)
            if payload.startswith(HTTP_METHODS):
                req = parse_http_request(payload)
                req.update({"src": src, "dst": dst, "dport": tcp.dport, "ts": ts, "frame": frame})
                self.http_requests.append(req)
                return "HTTP"
            if payload.startswith(b"HTTP/1."):
                return "HTTP"
            # Sama seperti Wireshark: paket tanpa isi (SYN, ACK, FIN) dihitung sebagai TCP,
            # hanya paket yang membawa record TLS yang dihitung HTTPS.
            if payload[:1] in (b"\x14", b"\x15", b"\x16", b"\x17") and payload[1:2] == b"\x03":
                sni = parse_sni(payload)
                if sni:
                    self.tls_sni.append({"src": src, "dst": dst, "sni": sni, "ts": ts, "frame": frame})
                return "HTTPS (TLS)"
            return "TCP (lainnya)"

        if pkt.haslayer(UDP):
            self.transport["UDP"] += 1
            udp = pkt[UDP]
            if pkt.haslayer(DNS) and (udp.sport == 53 or udp.dport == 53 or udp.sport == 5353 or udp.dport == 5353):
                return self.handle_dns(pkt, src, dst, ts, frame, udp.sport, udp.dport)
            if udp.dport == 443 or udp.sport == 443:
                return "QUIC (HTTPS/UDP)"
            return "UDP (lainnya)"

        self.transport["Lainnya"] += 1
        return "Lainnya"

    def handle_dns(self, pkt, src, dst, ts, frame, sport, dport):
        dns = pkt[DNS]
        # Beberapa paket DNS tidak berisi pertanyaan (misal pengumuman mDNS dari HP/TV)
        if not dns.qd:
            return "DNS"
        try:
            q = dns.qd[0] if isinstance(dns.qd, list) else dns.qd
            qname = q.qname.decode(errors="replace").rstrip(".") if isinstance(q.qname, bytes) else str(q.qname).rstrip(".")
            qtype = str(q.get_field("qtype").i2repr(q, q.qtype))
        except (IndexError, AttributeError, TypeError):
            return "DNS"
        if dns.qr == 0:
            self.dns_pending[(src, sport, dns.id)] = len(self.dns_queries)
            self.dns_queries.append({
                "frame": frame, "ts": ts, "client": src, "server": dst, "qname": qname,
                "qtype": qtype, "rcode": None, "answer": "", "latency_ms": None,
            })
        else:
            idx = self.dns_pending.pop((dst, dport, dns.id), None)
            if idx is not None:
                q = self.dns_queries[idx]
                q["rcode"] = dns.rcode
                q["latency_ms"] = round((ts - q["ts"]) * 1000, 2)
                answers = []
                for i in range(dns.ancount or 0):
                    try:
                        rr = dns.an[i]
                        rdata = rr.rdata
                        if isinstance(rdata, list):
                            rdata = b" ".join(rdata)
                        answers.append(rdata.decode(errors="replace") if isinstance(rdata, bytes) else str(rdata))
                    except (IndexError, AttributeError):
                        break
                q["answer"] = ", ".join(answers)
        return "DNS"


# ---------------------------------------------------------------------------
# Deteksi
# ---------------------------------------------------------------------------
def detect(a):
    findings = []

    # 1. Port scan
    for (src, dst), ports in a.scan_ports.items():
        if len(ports) >= PORTSCAN_MIN_PORTS:
            open_ports = sorted(a.handshake_ok.get((src, dst), set()) & ports)
            rst = a.rst_count.get((dst, src), 0)
            findings.append({
                "jenis": "Port scan",
                "tingkat": "Tinggi",
                "sumber": src, "tujuan": dst,
                "bukti": f"SYN ke {len(ports)} port berbeda; {rst} balasan RST (port tertutup); port terbuka: {open_ports or '-'}",
                "contoh_paket": a.scan_frames[(src, dst)],
                "filter": f"ip.src=={src} && ip.dst=={dst} && tcp.flags.syn==1 && tcp.flags.ack==0",
                "rekomendasi": f"Cek perangkat {src}. Blokir atau isolasi jika tidak dikenal; tutup port {open_ports} jika tidak dipakai.",
            })

    # 2. Beaconing
    scanners = {(f["sumber"], f["tujuan"]) for f in findings if f["jenis"] == "Port scan"}
    for (src, dst, dport), starts in a.syn_starts.items():
        if (src, dst) in scanners or len(starts) < BEACON_MIN_CONNECTIONS:
            continue
        times = sorted(t for t, _ in starts)
        gaps = [b - a_ for a_, b in zip(times, times[1:])]
        if len(gaps) < 2:
            continue
        mean = statistics.mean(gaps)
        if mean < 5:            # koneksi beruntun cepat (browsing biasa), bukan beacon
            continue
        cv = statistics.pstdev(gaps) / mean if mean else 1
        if cv <= BEACON_MAX_CV:
            findings.append({
                "jenis": "Beaconing (indikasi C2)",
                "tingkat": "Tinggi",
                "sumber": src, "tujuan": f"{dst}:{dport}",
                "bukti": f"{len(starts)} koneksi dengan jeda rata-rata {mean:.1f} detik (variasi {cv * 100:.1f}%) — sangat teratur seperti mesin",
                "contoh_paket": [f for _, f in starts[:5]],
                "filter": f"ip.dst=={dst} && tcp.dstport=={dport} && tcp.flags.syn==1",
                "rekomendasi": f"Isolasi {src}, scan antivirus, dan cek reputasi {dst} di VirusTotal/AbuseIPDB.",
            })

    # 3. DNS tunneling
    by_base = defaultdict(list)
    for q in a.dns_queries:
        by_base[(q["client"], base_domain(q["qname"]))].append(q)
    for (client, base), qs in by_base.items():
        unique = {q["qname"] for q in qs}
        long_q = [q for q in qs if len(q["qname"]) > DNS_LONG_QNAME]
        high_ent = [q for q in qs if entropy(q["qname"].split(".")[0]) > DNS_HIGH_ENTROPY and len(q["qname"].split(".")[0]) > 20]
        txt = [q for q in qs if q["qtype"] == "TXT"]
        if len(unique) >= DNS_TUNNEL_MIN_UNIQUE and (len(long_q) + len(high_ent)) >= len(qs) * 0.5:
            avg_len = statistics.mean(len(q["qname"]) for q in qs)
            findings.append({
                "jenis": "DNS tunneling",
                "tingkat": "Tinggi",
                "sumber": client, "tujuan": base,
                "bukti": f"{len(unique)} subdomain unik, rata-rata panjang nama {avg_len:.0f} karakter, {len(txt)} query TXT. Contoh: {qs[0]['qname'][:70]}",
                "contoh_paket": [q["frame"] for q in qs[:5]],
                "filter": f'dns.qry.name contains "{base}"',
                "rekomendasi": f"Blokir domain {base} di DNS/firewall dan periksa proses di {client} yang membuat query ini.",
            })

    # 4. Banyak NXDOMAIN (DGA)
    nx_by_client = defaultdict(list)
    for q in a.dns_queries:
        if q["rcode"] == 3:
            nx_by_client[q["client"]].append(q)
    for client, qs in nx_by_client.items():
        if len(qs) >= NXDOMAIN_MIN:
            sample = ", ".join(q["qname"] for q in qs[:3])
            findings.append({
                "jenis": "Banyak NXDOMAIN (indikasi DGA)",
                "tingkat": "Sedang",
                "sumber": client, "tujuan": "DNS server",
                "bukti": f"{len(qs)} domain tidak ditemukan. Contoh: {sample}",
                "contoh_paket": [q["frame"] for q in qs[:5]],
                "filter": f"ip.addr=={client} && dns.flags.rcode==3",
                "rekomendasi": f"Domain acak beruntun biasa dipakai malware untuk mencari server C2. Periksa {client}.",
            })

    # 5. HTTP mencurigakan
    seen = set()
    for r in a.http_requests:
        reasons = []
        if r["host"] and is_ip(r["host"]):
            reasons.append("Host berupa IP langsung (tanpa nama domain)")
        if any(h in r["user_agent"] for h in OLD_USER_AGENT_HINTS):
            reasons.append(f"User-Agent tidak wajar: '{r['user_agent']}'")
        if not reasons:
            continue
        key = (r["src"], r["dst"], r["dport"], tuple(reasons))
        if key in seen:
            continue
        seen.add(key)
        count = sum(1 for x in a.http_requests if (x["src"], x["dst"], x["dport"]) == key[:3])
        findings.append({
            "jenis": "HTTP mencurigakan",
            "tingkat": "Sedang",
            "sumber": r["src"], "tujuan": f"{r['dst']}:{r['dport']}",
            "bukti": f"{count} request {r['method']} {r['uri']}; " + "; ".join(reasons),
            "contoh_paket": [x["frame"] for x in a.http_requests if (x["src"], x["dst"], x["dport"]) == key[:3]][:5],
            "filter": f"ip.dst=={r['dst']} && http.request",
            "rekomendasi": "Traffic tanpa enkripsi ke IP langsung dengan User-Agent kuno adalah pola khas malware.",
        })

    # 6. Port tujuan tidak umum (yang berhasil handshake)
    flagged_dst = {f["tujuan"] for f in findings}
    for (client, server), ports in a.handshake_ok.items():
        if (client, server) in scanners:
            continue
        for p in sorted(ports - COMMON_TCP_PORTS):
            if f"{server}:{p}" in flagged_dst:
                continue
            findings.append({
                "jenis": "Port tidak umum",
                "tingkat": "Rendah",
                "sumber": client, "tujuan": f"{server}:{p}",
                "bukti": f"Koneksi TCP berhasil ke port {p}, yang bukan port layanan umum",
                "contoh_paket": [f for _, f in a.syn_starts.get((client, server, p), [])][:5],
                "filter": f"ip.addr=={server} && tcp.port=={p}",
                "rekomendasi": "Pastikan aplikasi yang memakai port ini memang dikenal.",
            })

    order = {"Tinggi": 0, "Sedang": 1, "Rendah": 2}
    findings.sort(key=lambda f: order[f["tingkat"]])
    return findings


# ---------------------------------------------------------------------------
# Grafik
# ---------------------------------------------------------------------------
def style_axes(ax):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=TEXT_2, labelsize=9)
    ax.title.set_color(TEXT)


def hbar(path, labels, values, title, xlabel):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(8, max(2.5, 0.42 * len(labels) + 1)), dpi=150)
    y = range(len(labels))[::-1]
    ax.barh(list(y), values, color=BLUE, height=0.6)
    ax.set_yticks(list(y))
    ax.set_yticklabels(labels, color=TEXT)
    ax.set_xlabel(xlabel, color=TEXT_2, fontsize=9)
    ax.set_title(title, loc="left", fontsize=12, fontweight="bold")
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    style_axes(ax)
    vmax = max(values) if values else 1
    for yi, v in zip(y, values):
        ax.text(v + vmax * 0.01, yi, f"{v:,}", va="center", fontsize=8, color=TEXT_2)
    ax.set_xlim(0, vmax * 1.12)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def timeline_chart(path, a, findings):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    start = min(a.timeline)
    xs = sorted(a.timeline)
    full = list(range(start, max(xs) + 10, 10))
    ys = [a.timeline.get(x, 0) for x in full]
    rel = [(x - start) / 60 for x in full]

    fig, ax = plt.subplots(figsize=(9, 3.2), dpi=150)
    ax.plot(rel, ys, color=BLUE, linewidth=2)
    ax.fill_between(rel, ys, color=BLUE, alpha=0.08, linewidth=0)
    ax.set_xlabel("Menit sejak capture dimulai", color=TEXT_2, fontsize=9)
    ax.set_ylabel("Paket per 10 detik", color=TEXT_2, fontsize=9)
    ax.set_title("Volume traffic sepanjang waktu", loc="left", fontsize=12, fontweight="bold")
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    style_axes(ax)
    peak_i = max(range(len(ys)), key=lambda i: ys[i])
    ax.annotate(f"puncak {ys[peak_i]} paket", (rel[peak_i], ys[peak_i]), xytext=(8, -4),
                textcoords="offset points", fontsize=8, color=TEXT_2)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Laporan
# ---------------------------------------------------------------------------
def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def md_table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c).replace("|", "\\|") for c in r) + " |")
    return "\n".join(out)


def build_report(a, findings, pcap_path, name, out_dir):
    charts = os.path.join(out_dir, "charts")
    os.makedirs(charts, exist_ok=True)

    duration = (a.last_ts - a.first_ts) if a.total else 0
    start_str = datetime.fromtimestamp(a.first_ts, timezone.utc).strftime("%d-%m-%Y %H:%M:%S UTC") if a.total else "-"

    # --- protokol ---
    proto_items = a.proto.most_common()
    hbar(os.path.join(charts, "protokol.png"), [p for p, _ in proto_items], [c for _, c in proto_items],
         "Jumlah paket per protokol", "Jumlah paket")

    # --- DNS ---
    qnames = Counter(base_domain(q["qname"]) for q in a.dns_queries)
    top_dns = qnames.most_common(10)
    if top_dns:
        hbar(os.path.join(charts, "dns_top_domain.png"), [d for d, _ in top_dns], [c for _, c in top_dns],
             "10 domain induk paling sering di-query", "Jumlah query")
    qtypes = Counter(q["qtype"] for q in a.dns_queries)
    rcodes = Counter({0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(q["rcode"], "Tanpa jawaban" if q["rcode"] is None else f"rcode {q['rcode']}")
                     for q in a.dns_queries)
    lat = [q["latency_ms"] for q in a.dns_queries if q["latency_ms"] is not None]

    timeline_chart(os.path.join(charts, "timeline.png"), a, findings)

    # --- CSV ---
    write_csv(os.path.join(out_dir, "dns_queries.csv"), a.dns_queries,
              ["frame", "client", "server", "qname", "qtype", "rcode", "answer", "latency_ms"])
    write_csv(os.path.join(out_dir, "temuan_mencurigakan.csv"),
              [{**f, "contoh_paket": " ".join(map(str, f["contoh_paket"]))} for f in findings],
              ["tingkat", "jenis", "sumber", "tujuan", "bukti", "contoh_paket", "filter", "rekomendasi"])
    conv_rows = sorted(({"ip_a": k[0], "ip_b": k[1], "packets": v["packets"], "bytes": v["bytes"],
                         "protokol": ", ".join(p for p, _ in v["protocols"].most_common())}
                        for k, v in a.conversations.items()), key=lambda r: -r["bytes"])
    write_csv(os.path.join(out_dir, "conversations.csv"), conv_rows, ["ip_a", "ip_b", "protokol", "packets", "bytes"])
    with open(os.path.join(out_dir, "temuan.json"), "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2, ensure_ascii=False)

    # --- Markdown ---
    tingkat = Counter(f["tingkat"] for f in findings)
    L = []
    L.append(f"# Laporan Analisis Jaringan — `{name}`\n")
    L.append(f"> Dibuat otomatis oleh `analyzer/analyze.py` pada {datetime.now().strftime('%d-%m-%Y %H:%M')}. "
             "Verifikasi tiap temuan di Wireshark memakai filter yang tercantum.\n")

    L.append("## 1. Ringkasan\n")
    L.append(md_table(["Item", "Nilai"], [
        ["File", f"`{os.path.basename(pcap_path)}`"],
        ["Mulai capture", start_str],
        ["Durasi", f"{duration / 60:.1f} menit ({duration:.0f} detik)"],
        ["Total paket", f"{a.total:,}"],
        ["Total data", fmt_bytes(a.total_bytes)],
        ["DNS query", f"{len(a.dns_queries):,}"],
        ["HTTP request", f"{len(a.http_requests):,}"],
        ["Situs HTTPS (SNI)", f"{len({s['sni'] for s in a.tls_sni}):,} nama unik"],
        ["Temuan mencurigakan", f"{len(findings)} (Tinggi: {tingkat['Tinggi']}, Sedang: {tingkat['Sedang']}, Rendah: {tingkat['Rendah']})"],
    ]))
    L.append("")
    if findings:
        L.append("**Kesimpulan singkat:** " + "; ".join(
            f"{f['jenis']} dari `{f['sumber']}`" for f in findings if f["tingkat"] == "Tinggi") + ".\n"
            if tingkat["Tinggi"] else "**Kesimpulan singkat:** tidak ada temuan tingkat tinggi.\n")
    else:
        L.append("**Kesimpulan singkat:** tidak ditemukan pola mencurigakan dengan ambang batas yang dipakai.\n")
    L.append("![Timeline](charts/timeline.png)\n")

    L.append("## 2. Identifikasi Protokol\n")
    L.append("![Protokol](charts/protokol.png)\n")
    total = a.total or 1
    proto_desc = {
        "HTTPS (TLS)": ("HTTPS", "`tls`", "Web terenkripsi. Isi tidak terbaca, tapi nama situs terlihat di SNI."),
        "DNS": ("DNS", "`dns`", "Menerjemahkan nama domain menjadi alamat IP."),
        "HTTP": ("HTTP", "`http`", "Web tanpa enkripsi. Isi request bisa dibaca siapa saja di jaringan."),
        "QUIC (HTTPS/UDP)": ("HTTPS via UDP", "`quic` / `udp.port==443`", "HTTPS versi baru (HTTP/3), dipakai Google/YouTube."),
        "TCP (lainnya)": ("TCP", "`tcp && !tls && !http`", "Paket kontrol TCP (SYN, ACK, FIN, RST) dan TCP tanpa protokol yang dikenali."),
        "UDP (lainnya)": ("UDP", "`udp`", "Paket UDP selain DNS/QUIC."),
        "ICMP": ("ICMP", "`icmp`", "Ping dan pesan error jaringan."),
        "ARP": ("ARP", "`arp`", "Mencari alamat MAC dari alamat IP di jaringan lokal."),
        "Lainnya": ("Lainnya", "-", "Protokol lain."),
    }
    rows = []
    for p, c in proto_items:
        _, flt, desc = proto_desc.get(p, (p, "-", ""))
        rows.append([p, f"{c:,}", f"{c / total * 100:.1f}%", flt, a.example_frame.get(p, "-"), desc])
    L.append(md_table(["Protokol", "Paket", "%", "Filter Wireshark", "Contoh No.", "Penjelasan"], rows))
    L.append("")
    L.append(f"Lapisan transport: " + ", ".join(f"{k} {v:,} paket" for k, v in a.transport.most_common()) + ".\n")
    L.append("Catatan: DNS dan QUIC berjalan di atas UDP; HTTP dan HTTPS berjalan di atas TCP.\n")

    if a.tls_sni:
        L.append("### Situs HTTPS yang terdeteksi (TLS SNI)\n")
        sni_count = Counter(s["sni"] for s in a.tls_sni).most_common(15)
        L.append(md_table(["Nama situs (SNI)", "Jumlah koneksi"], sni_count))
        L.append("\nFilter: `tls.handshake.extensions_server_name`\n")

    if a.http_requests:
        L.append("### HTTP request (tidak terenkripsi)\n")
        rows = [[r["frame"], r["src"], r["method"], r["host"], r["uri"][:40], r["user_agent"][:45]] for r in a.http_requests[:15]]
        L.append(md_table(["No.", "Klien", "Metode", "Host", "URI", "User-Agent"], rows))
        L.append("")

    L.append("## 3. Analisis DNS Request\n")
    if a.dns_queries:
        if top_dns:
            L.append("![DNS](charts/dns_top_domain.png)\n")
        L.append(md_table(["Item", "Nilai"], [
            ["Total query", f"{len(a.dns_queries):,}"],
            ["Nama domain unik", f"{len({q['qname'] for q in a.dns_queries}):,}"],
            ["Tipe query", ", ".join(f"{k}: {v}" for k, v in qtypes.most_common())],
            ["Status jawaban", ", ".join(f"{k}: {v}" for k, v in rcodes.most_common())],
            ["Waktu respons rata-rata", f"{statistics.mean(lat):.1f} ms" if lat else "-"],
            ["Waktu respons terlama", f"{max(lat):.1f} ms" if lat else "-"],
        ]))
        L.append("")
        L.append("**Filter yang dipakai:** `dns.flags.response==0` (query), `dns.flags.rcode==3` (NXDOMAIN), `dns.qry.type==16` (TXT)\n")
        L.append("Detail semua query ada di `dns_queries.csv`.\n")
    else:
        L.append("Tidak ada traffic DNS di capture ini.\n")

    L.append("## 4. Koneksi Mencurigakan\n")
    if not findings:
        L.append("Tidak ada temuan. Ini bukan jaminan jaringan aman; ambang batas bisa diubah di bagian atas `analyze.py`.\n")
    for i, f in enumerate(findings, 1):
        L.append(f"### 4.{i} {f['jenis']} — tingkat **{f['tingkat']}**\n")
        L.append(md_table(["", ""], [
            ["Sumber", f"`{f['sumber']}`"],
            ["Tujuan", f"`{f['tujuan']}`"],
            ["Bukti", f["bukti"]],
            ["Contoh No. paket", ", ".join(map(str, f["contoh_paket"])) or "-"],
            ["Filter Wireshark", f"`{f['filter']}`"],
            ["Rekomendasi", f["rekomendasi"]],
        ]))
        L.append("")

    L.append("## 5. Percakapan Terbesar\n")
    rows = [[r["ip_a"], r["ip_b"], r["protokol"], f"{r['packets']:,}", fmt_bytes(r["bytes"])] for r in conv_rows[:10]]
    L.append(md_table(["IP A", "IP B", "Protokol", "Paket", "Data"], rows))
    L.append("\nData lengkap: `conversations.csv`. Di Wireshark: **Statistics → Conversations**.\n")

    L.append("## 6. Batasan\n")
    L.append("- Deteksi memakai aturan sederhana (ambang batas), jadi bisa ada *false positive* dan *false negative*.\n"
             "- Isi HTTPS terenkripsi sehingga tidak dianalisis; yang terlihat hanya metadata (IP, port, SNI, ukuran, waktu).\n"
             "- Setiap temuan sebaiknya diverifikasi manual di Wireshark.\n")

    path = os.path.join(out_dir, "laporan.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))
    return path


def main():
    ap = argparse.ArgumentParser(description="Analisis file PCAP dan buat laporan otomatis.")
    ap.add_argument("pcap", help="Path file .pcap / .pcapng")
    ap.add_argument("--name", help="Nama laporan (default: nama file)")
    ap.add_argument("--out", default="reports", help="Folder output (default: reports)")
    args = ap.parse_args()

    name = args.name or os.path.splitext(os.path.basename(args.pcap))[0]
    out_dir = os.path.join(args.out, name)
    os.makedirs(out_dir, exist_ok=True)

    a = Analysis()
    print(f"[..] Membaca {args.pcap}")
    with PcapReader(args.pcap) as reader:
        for frame, pkt in enumerate(reader, 1):
            a.feed(pkt, frame)
    if a.total == 0:
        print("[!] File tidak berisi paket.")
        return
    findings = detect(a)
    path = build_report(a, findings, args.pcap, name, out_dir)
    print(f"[OK] {a.total:,} paket dianalisis, {len(findings)} temuan mencurigakan")
    if a.skipped:
        print(f"[i] {a.skipped} paket tidak bisa dibaca dan dilewati")
    for f in findings:
        print(f"     - [{f['tingkat']}] {f['jenis']}: {f['sumber']} -> {f['tujuan']}")
    print(f"[OK] Laporan: {path}")


if __name__ == "__main__":
    main()
