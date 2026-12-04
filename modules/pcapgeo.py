# modules/pcapgeo.py
# GeoIP + ASN — compact + full SOC mode

import os
import json
from scapy.all import rdpcap, IP
from modules.geoip import geoip_lookup
from modules.asn import asn_lookup


COUNTRY_FLAGS = {
    "Italy": "🇮🇹",
    "United States": "🇺🇸",
    "Germany": "🇩🇪",
    "Canada": "🇨🇦",
    "France": "🇫🇷",
    "United Kingdom": "🇬🇧",
    "Netherlands": "🇳🇱",
    "Switzerland": "🇨🇭",
    "Spain": "🇪🇸",
    "Norway": "🇳🇴",
    "Sweden": "🇸🇪",
    "Unknown": "❓"
}

SUSPICIOUS_ASN_KEYWORDS = [
    "Hetzner", "netcup", "OVH", "DigitalOcean", "Contabo",
    "Linode", "Leaseweb", "Vultr", "M247", "Choopa"
]

CDN_KEYWORDS = ["Cloudflare", "Akamai", "Fastly"]

BIGTECH_KEYWORDS = ["Microsoft", "Google", "Amazon", "GitHub", "Telegram"]


def is_private_ip(ip: str) -> bool:
    return ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                          "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                          "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                          "172.30.", "172.31."))


def classify_ip_category(ip, asn_info):
    if is_private_ip(ip):
        return 0
    for kw in SUSPICIOUS_ASN_KEYWORDS:
        if kw.lower() in asn_info.lower():
            return 1
    for kw in CDN_KEYWORDS:
        if kw.lower() in asn_info.lower():
            return 2
    for kw in BIGTECH_KEYWORDS:
        if kw.lower() in asn_info.lower():
            return 3
    return 4


def load_tor_exit_nodes():
    path = "/opt/nanobot/data/tor_exit_nodes.txt"
    if not os.path.exists(path):
        return set()
    nodes = set()
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                nodes.add(line)
    return nodes


def compute_threat_score(ip, location, asn_info, is_tor):
    if is_private_ip(ip):
        return 0
    score = 10
    for kw in CDN_KEYWORDS:
        if kw.lower() in asn_info.lower():
            return 0
    for kw in BIGTECH_KEYWORDS:
        if kw.lower() in asn_info.lower():
            return 5
    for kw in SUSPICIOUS_ASN_KEYWORDS:
        if kw.lower() in asn_info.lower():
            score += 40
    if is_tor:
        score += 50
    if any(c in location for c in ["Russia", "China", "Iran", "North Korea"]):
        score += 20
    return max(0, min(score, 100))


def classify_service(asn_info):
    lower = asn_info.lower()
    if any(kw.lower() in lower for kw in CDN_KEYWORDS):
        return "CDN / Edge"
    if "github" in lower:
        return "Developer platform"
    if "telegram" in lower:
        return "Messaging platform"
    if "microsoft" in lower or "azure" in lower:
        return "Cloud / Microsoft"
    if "google" in lower:
        return "Cloud / Google"
    if "amazon" in lower or "aws" in lower:
        return "Cloud / Amazon"
    if any(kw.lower() in lower for kw in SUSPICIOUS_ASN_KEYWORDS):
        return "Hosting / VPS (potentialmente rischioso)"
    return "Generic / Unknown"


def classify_external_target(asn_info):
    lower = asn_info.lower()
    if any(kw.lower() in lower for kw in CDN_KEYWORDS):
        return "CDN / Edge"
    if any(kw.lower() in lower for kw in BIGTECH_KEYWORDS):
        return "Well-known service"
    if any(kw.lower() in lower for kw in SUSPICIOUS_ASN_KEYWORDS):
        return "Suspicious VPS"
    return "Generic"

def parse_pcapgeo_args(pcap_id):
    mode = "compact"
    if isinstance(pcap_id, str):
        parts = pcap_id.split()
        if len(parts) >= 1 and parts[0].isdigit():
            pid = int(parts[0])
            if len(parts) > 1 and parts[1].lower() == "full":
                mode = "full"
            return pid, mode
    try:
        return int(pcap_id), mode
    except:
        return pcap_id, mode


def handle_pcapgeo(pcap_id):
    pcap_id, mode = parse_pcapgeo_args(pcap_id)

    pcap_dir = "/tmp/nanobot/pcap"
    path = os.path.join(pcap_dir, pcap_id)
    if not os.path.exists(path):
        path = os.path.join(pcap_dir, f"{pcap_id}.pcap")
        if not os.path.exists(path):
            return f"❌ File PCAP non trovato: {pcap_id}"
    packets = rdpcap(path)

    ips = set()
    flows = []

    for pkt in packets:
        if pkt.haslayer(IP):
            src = pkt[IP].src
            dst = pkt[IP].dst
            ips.add(src)
            ips.add(dst)
            flows.append((src, dst))

    tor_nodes = load_tor_exit_nodes()

    results = []
    for ip in list(ips)[:50]:
        location_result = geoip_lookup(ip)
        location = location_result.get("country", "Unknown") if isinstance(location_result, dict) else str(location_result)
        asn_result = asn_lookup(ip)
        # Estrai la stringa ASN dal dizionario (chiave 'org' o 'asn')
        if isinstance(asn_result, dict):
            asn_info = asn_result.get('org', '') or asn_result.get('asn', '') or ''
        else:
            asn_info = str(asn_result)

        country = location.split(",")[-1].strip() if "," in location else location
        flag = COUNTRY_FLAGS.get(country, "❓")

        is_tor = ip in tor_nodes
        category = classify_ip_category(ip, asn_info)
        threat = compute_threat_score(ip, location, asn_info, is_tor)
        service = classify_service(asn_info)

        results.append({
            "ip": ip,
            "location": location,
            "asn": asn_info,
            "flag": flag,
            "category": category,
            "is_tor": is_tor,
            "threat": threat,
            "service": service
        })

    results.sort(key=lambda x: (x["category"], -x["threat"]))

    msg = []
    title_mode = "FULL" if mode == "full" else "COMPACT"
    msg.append(f"🗺️ **GeoIP + ASN Analysis — PCAP #{pcap_id} ({title_mode})**")
    msg.append("")

    if mode == "compact":
        for r in results:
            ip = r["ip"]
            loc = r["location"]
            asn = r["asn"]
            flag = r["flag"]
            osint = f"https://ipinfo.io/{ip}"
            msg.append(f"• {flag} **{ip}** → {loc} ({asn})")
            msg.append(f"  🔗 {osint}")
            msg.append("")
        return "\n".join(msg)

    # FULL MODE
    for r in results:
        ip = r["ip"]
        loc = r["location"]
        asn = r["asn"]
        flag = r["flag"]
        threat = r["threat"]
        is_tor = r["is_tor"]
        service = r["service"]

        osint = f"https://ipinfo.io/{ip}"

        tags = []
        if is_private_ip(ip):
            tags.append("Internal")
        if is_tor:
            tags.append("TOR exit node")
        if any(kw.lower() in asn.lower() for kw in SUSPICIOUS_ASN_KEYWORDS):
            tags.append("Suspicious hosting / VPS")
        if any(kw.lower() in asn.lower() for kw in CDN_KEYWORDS):
            tags.append("CDN")
        if any(kw.lower() in asn.lower() for kw in BIGTECH_KEYWORDS):
            tags.append("Well-known service")

        tag_str = f" [{' | '.join(tags)}]" if tags else ""

        msg.append(f"• {flag} **{ip}** → {loc} ({asn})")
        msg.append(f"  🧠 Threat score: {threat}/100{tag_str}")
        msg.append(f"  🛰️ Service: {service}")
        msg.append(f"  🔗 OSINT: {osint}")
        msg.append("")

    # Internal → External communication (Top 10, percentuali, anomalie, raggruppamenti)
    flow_counts = {}

    for src, dst in flows:
        if is_private_ip(src) and not is_private_ip(dst):
            dst_info = next((r for r in results if r["ip"] == dst), None)
            if dst_info:
                category = classify_external_target(dst_info["asn"])
                key = (src, dst, category)
                flow_counts[key] = flow_counts.get(key, 0) + 1

    if flow_counts:
        total_flows = sum(flow_counts.values())
        msg.append("🔄 **Internal → External Communication (Top 10)**")

        # Ordina per volume e prendi i primi 10
        sorted_flows = sorted(flow_counts.items(), key=lambda x: -x[1])[:10]

        # Raggruppamento per IP interno
        grouped = {}
        for (src, dst, category), count in sorted_flows:
            if src not in grouped:
                grouped[src] = []
            grouped[src].append((dst, category, count))

        for src, entries in grouped.items():
            msg.append(f"**{src}**")
            for dst, category, count in entries:
                perc = (count / total_flows) * 100
                anomaly = "⚠️ " if count >= 500 else ""

                # Mini-grafico ASCII (40 caratteri)
                max_count = sorted_flows[0][1]  # valore massimo nel Top 10
                bar_len = int((count / max_count) * 40)
                bar = "█" * bar_len

                msg.append(f"   {anomaly}{dst} ({category}) — {count} volte ({perc:.1f}%)")
                msg.append(f"      {bar}")
            msg.append("")

        # Raggruppamento per categoria
        msg.append("📦 **Raggruppamento per categoria**")
        cat_group = {}
        for (src, dst, category), count in sorted_flows:
            if category not in cat_group:
                cat_group[category] = []
            cat_group[category].append((dst, count))

        for category, entries in cat_group.items():
            msg.append(f"**{category}**")
            for dst, count in entries:
                msg.append(f"   {dst} — {count} volte")
            msg.append("")

    # Heatmap geografica
    country_count = {}
    for r in results:
        loc = r["location"]
        country = loc.split(",")[-1].strip() if "," in loc else loc
        country_count[country] = country_count.get(country, 0) + 1

    if country_count:
        msg.append("🌍 **Distribuzione geografica IP**")
        for country, count in sorted(country_count.items(), key=lambda x: -x[1]):
            flag = COUNTRY_FLAGS.get(country, "❓")
            msg.append(f"• {flag} {country}: {count}")
        msg.append("")

    return "\n".join(msg)

def pcap_info(pcap_id):
    """
    Wrapper compatibile per campaign_story.
    Ritorna la stessa stringa di handle_pcapgeo(pcap_id).
    """
    return handle_pcapgeo(pcap_id)
