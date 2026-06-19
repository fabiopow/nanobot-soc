# ---------------------------------------------------------
# CAMPAIGN STORY ENGINE (FULL-SOC + OSINT)
# ---------------------------------------------------------

from collections import Counter
from datetime import datetime
from ipaddress import ip_address, ip_network

from scapy.all import Ether

from modules.intelligence import load_events
from modules.mitre import map_mitre
from modules.pcap_tools import (
    extract_packets_from_eve,
    decode_base64_packets,
    summarize_pcap,
)
from modules.osint import osint_lookup
from modules.osint_normalizer import normalize_osint


INTERNAL_NETWORKS = [
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
]


def is_internal_ip(ip: str) -> bool:
    try:
        ip_obj = ip_address(ip)
    except Exception:
        return False
    return any(ip_obj in net for net in INTERNAL_NETWORKS)


def clean_signature(sig: str) -> str:
    if not sig:
        return "UNKNOWN"

    if sig.startswith("SURICATA "):
        sig = sig.replace("SURICATA ", "", 1)

    if "unable to match response" in sig:
        return "HTTP: unable to match response"

    if "packet out of window" in sig:
        return "STREAM ESTABLISHED (out of window)"

    return sig


def _osint_enrich_ip(ip: str) -> tuple[dict, dict]:
    """
    Restituisce (osint_raw, osint_norm) per un IP.
    Usa solo OSINT esterno (data vuoto) per non appesantire.
    """
    try:
        raw = osint_lookup(ip, {})
        norm = normalize_osint(raw)
        return raw, norm
    except Exception:
        return {}, {}


def _format_osint_badge(osint_raw: dict, osint_norm: dict) -> str:
    if not isinstance(osint_raw, dict):
        return ""
    badge = osint_raw.get("risk_badge", "⚪")
    risk = osint_raw.get("risk", "N/A")
    infra = osint_raw.get("infra", "UNKNOWN")
    conf = osint_raw.get("confidence", "N/A")
    return f"{badge} {risk} | {infra} | conf: {conf}"


def _build_main_ip_osint_section(ip: str) -> list[str]:
    raw, norm = _osint_enrich_ip(ip)
    if not raw and not norm:
        return []

    lines: list[str] = []
    lines.append("🌐 **OSINT Campaign Context**")

    badge_line = _format_osint_badge(raw, norm)
    if badge_line:
        lines.append(f"- Profilo OSINT: {badge_line}")

    if isinstance(norm, dict):
        ga = norm.get("global_activity")
        rf = norm.get("risk_factors", [])
        beh = norm.get("behavior")
        notes = norm.get("notes")
        conf = norm.get("confidence")

        if ga:
            lines.append(f"- Attività globale: `{ga}`")
        if rf:
            lines.append(f"- Fattori di rischio: {', '.join(rf)}")
        if beh:
            lines.append(f"- Comportamento: {beh}")
        if notes:
            lines.append(f"- Note OSINT: {notes}")
        if conf is not None:
            lines.append(f"- Confidenza OSINT: `{conf}/100`")

    lines.append("")
    return lines


def extract_flows_from_raw(raw_packets):
    flows = Counter()

    for raw in raw_packets:
        try:
            pkt = Ether(raw)
            if hasattr(pkt, "payload") and hasattr(pkt.payload, "sport"):
                src = pkt.payload.sport
                dst = pkt.payload.dport
                proto = pkt.payload.name
                flows[f"{proto} {src} → {dst}"] += 1
        except Exception:
            continue

    if not flows:
        return None

    top = flows.most_common(1)[0]
    return f"{top[0]} ({top[1]} pkt)"


def classify_mitre(events):
    mitre_hits = []

    for e in events:
        sig = e.get("signature")
        if not sig:
            continue

        mapped = map_mitre(sig)
        if mapped != "N/A":
            mitre_hits.append(mapped)

    return Counter(mitre_hits)


def build_timeline(events, has_pcap):
    cleaned = []

    for e in events:
        ts = e.get("timestamp")
        if not ts:
            continue

        try:
            ts_obj = ts if isinstance(ts, datetime) else datetime.fromisoformat(str(ts))
            ts_str = ts_obj.strftime("%Y-%m-%d %H:%M:%S")
            cleaned.append((ts_obj, ts_str, e))
        except Exception:
            continue

    if not cleaned:
        return "Nessun dato temporale disponibile."

    cleaned.sort(key=lambda x: x[0])

    first_events = cleaned[:5]

    mitre_events = []
    for ts_obj, ts_str, e in cleaned:
        sig = clean_signature(e.get("signature"))
        mapped = map_mitre(sig)
        if mapped != "N/A":
            mitre_events.append((ts_obj, ts_str, e, mapped))

    mitre_events = mitre_events[:5]

    lines = []

    # Eventi principali
    for ts_obj, ts_str, e in first_events:
        sig = clean_signature(e.get("signature"))
        src = e.get("src_ip") or "N/A"
        dst = e.get("dest_ip") or "N/A"
        pcap_icon = "📦" if has_pcap else ""
        event_id = e.get("_id") or e.get("event_id") or "N/A"
        id_tag = f"(id: {event_id})" if has_pcap else ""
        lines.append(f"- `{ts_str}` → **{sig}**  `{src}` → `{dst}` {pcap_icon} {id_tag}")

    # Eventi MITRE
    if mitre_events:
        lines.append("\n🔎 **Eventi MITRE rilevanti**")
        for ts_obj, ts_str, e, mapped in mitre_events:
            sig = clean_signature(e.get("signature"))
            src = e.get("src_ip") or "N/A"
            dst = e.get("dest_ip") or "N/A"
            tag = mapped.split(" ")[0]
            pcap_icon = "📦" if has_pcap else ""
            event_id = e.get("_id") or e.get("event_id") or "N/A"
            id_tag = f"(id: {event_id})" if has_pcap else ""
            lines.append(f"- `{ts_str}` → **{sig}**  `{src}` → `{dst}` [{tag}] {pcap_icon} {id_tag}")

    return "\n".join(lines)


def build_campaign_story_osint(ip_filter: str) -> str:
    """
    Versione FULL-SOC con:
    - PCAP awareness
    - Timeline con 📦 + ID evento
    - OSINT per IP principale
    - OSINT per host esterni
    """

    all_events = load_events()
    events = [
        e for e in all_events
        if e.get("src_ip") == ip_filter or e.get("dest_ip") == ip_filter
    ]

    if not events:
        return f"❌ Nessun evento trovato per {ip_filter}."

    sig_count = Counter(e.get("signature", "UNKNOWN") for e in events)
    ip_count = Counter(e.get("src_ip") for e in events if e.get("src_ip"))

    mitre_map = classify_mitre(events)

    # PCAP availability (IP-based)
    packets = extract_packets_from_eve(ip_filter)
    has_pcap = len(packets) > 0

    msg: list[str] = []
    msg.append(f"🛡 **Campaign Story — {ip_filter}**\n")

    # Executive Summary
    msg.append("📌 **Executive Summary**")
    msg.append(f"- Eventi correlati: **{len(events)}**")

    dominant_sig = clean_signature(sig_count.most_common(1)[0][0])
    msg.append(f"- Signature dominante: **{dominant_sig}**")

    top_ip = ip_count.most_common(1)[0][0]
    msg.append(f"- IP sorgente più attivo: `{top_ip}`")
    msg.append("")

    # Risk Assessment (semplice, basato su volume)
    msg.append("⚠️ **Risk Assessment**")
    if len(events) > 50000:
        msg.append("- Livello di rischio: **ALTO**")
    elif len(events) > 5000:
        msg.append("- Livello di rischio: **MEDIO**")
    else:
        msg.append("- Livello di rischio: **BASSO**")
    msg.append("")

    # IP Classification
    msg.append("🌐 **IP Classification**")
    if is_internal_ip(ip_filter):
        msg.append(f"- `{ip_filter}` classificato come **IP interno**")
    else:
        msg.append(f"- `{ip_filter}` classificato come **IP esterno**")
    msg.append("")

    # OSINT Campaign Context (IP principale)
    msg.extend(_build_main_ip_osint_section(ip_filter))

    # Traffic Summary
    msg.append("📊 **Traffic Summary**")

    outgoing = sum(1 for e in events if e.get("src_ip") == ip_filter)
    incoming = sum(1 for e in events if e.get("dest_ip") == ip_filter)

    msg.append(f"- Traffico in uscita: **{outgoing}**")
    msg.append(f"- Traffico in entrata: **{incoming}**")

    internal_hosts = set()
    external_hosts = set()

    for e in events:
        for ip in (e.get("src_ip"), e.get("dest_ip")):
            if not ip:
                continue
            if is_internal_ip(ip):
                internal_hosts.add(ip)
            else:
                external_hosts.add(ip)

    msg.append(f"- Host interni coinvolti: **{len(internal_hosts)}**")
    msg.append(f"- Host esterni coinvolti: **{len(external_hosts)}**")
    msg.append("")

    # Notable External Hosts + OSINT
    msg.append("🌍 **Notable External Hosts**")

    external_event_ips = [
        e.get("src_ip") for e in events if e.get("src_ip") and not is_internal_ip(e.get("src_ip"))
    ] + [
        e.get("dest_ip") for e in events if e.get("dest_ip") and not is_internal_ip(e.get("dest_ip"))
    ]

    ext_counter = Counter(external_event_ips)
    top_external = ext_counter.most_common(10)

    osint_cache: dict[str, tuple[dict, dict]] = {}
    for ip, _ in top_external:
        raw, norm = _osint_enrich_ip(ip)
        osint_cache[ip] = (raw, norm)

    if top_external:
        for ip, count in top_external:
            raw, norm = osint_cache.get(ip, ({}, {}))
            badge_line = _format_osint_badge(raw, norm)
            if badge_line:
                msg.append(f"- `{ip}` → {count} eventi | {badge_line}")
            else:
                msg.append(f"- `{ip}` → {count} eventi")
    else:
        msg.append("- Nessun host esterno rilevato.")
    msg.append("")

    # Protocol Summary
    msg.append("📡 **Protocol Summary**")

    proto_counter = Counter()
    for e in events:
        proto = e.get("proto")
        if proto:
            proto_counter[proto] += 1
        else:
            sig = (e.get("signature") or "").upper()
            if "HTTP" in sig:
                proto_counter["HTTP"] += 1
            elif "TLS" in sig:
                proto_counter["TLS"] += 1
            elif "DNS" in sig:
                proto_counter["DNS"] += 1
            else:
                proto_counter["UNKNOWN"] += 1

    for proto, count in proto_counter.most_common():
        msg.append(f"- {proto} → {count} eventi")
    msg.append("")

    # Top Signatures
    msg.append("🧩 **Top Signatures**")

    dominant = sig_count.most_common(1)[0][0]
    filtered_sigs = {sig: c for sig, c in sig_count.items() if sig != dominant}

    if filtered_sigs:
        for sig, count in Counter(filtered_sigs).most_common(10):
            msg.append(f"- {clean_signature(sig)} → {count} eventi")
    else:
        msg.append("- Nessuna signature aggiuntiva rilevata.")
    msg.append("")

    # Threat Level (volume + MITRE presence)
    msg.append("🔥 **Threat Level**")
    if len(events) > 50000 and mitre_map:
        msg.append("- **HIGH**")
    elif len(events) > 50000:
        msg.append("- **MEDIUM-HIGH**")
    elif len(events) > 5000:
        msg.append("- **MEDIUM**")
    else:
        msg.append("- **LOW**")
    msg.append("")

    # Analyst Notes (per ora riuso base)
    msg.append("📝 **Analyst Notes**")
    msg.append("- Il volume di traffico esterno è significativo e merita approfondimento.")
    msg.append("- La signature dominante indica possibili anomalie di connessione o scanning.")
    msg.append("- Gli host esterni più attivi dovrebbero essere verificati per reputazione e contesto applicativo.")
    msg.append("- Consigliata analisi dei pattern temporali, correlazione con altri asset e verifica OSINT mirata.")
    msg.append("")

    # MITRE
    msg.append("🧩 **MITRE**")
    if mitre_map:
        for tech, count in mitre_map.most_common(5):
            msg.append(f"- `{tech}` → {count} eventi")
    else:
        msg.append("Nessuna tecnica MITRE rilevata.")
    msg.append("")

    # Timeline
    msg.append("⏱️ **Timeline**")
    msg.append(build_timeline(events, has_pcap))
    msg.append("")

    # PCAP SECTION
    if has_pcap:
        msg.append("📦 **PCAP disponibile**")
        msg.append(f"- Usa: `/pcap {ip_filter}`")

        raw = decode_base64_packets(packets)
        summary = summarize_pcap(raw)

        msg.append(f"- Pacchetti: `{summary['total_packets']}`")
        msg.append(f"- Dimensione: `{summary['approx_size_kb']} KB`")

        flows = extract_flows_from_raw(raw)
        if flows:
            msg.append(f"- Flussi: {flows}")
        else:
            msg.append("- Flussi: nessun flusso rilevato")
    else:
        msg.append("📦 Nessun PCAP disponibile per questo IP.")

    msg.append("")

    return "\n".join(msg)
