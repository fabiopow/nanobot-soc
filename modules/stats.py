# modules/stats.py

from collections import Counter
from modules.intelligence import load_events, top_ip, top_signature

# ---------------------------------------------------------
# UTILS & GRAFICA
# ---------------------------------------------------------

def risk_badge(risk):
    if "LOW" in risk: return "🟢"
    if "MEDIUM" in risk: return "🟡"
    if "HIGH" in risk: return "🟠"
    return "🔴"

def ascii_bar(value, max_value, width=20):
    if max_value <= 0: return ""
    bars = int((value / max_value) * width)
    return "█" * bars

# ---------------------------------------------------------
# SANIFICAZIONE AGGRESSIVA
# ---------------------------------------------------------

def sanitize_events(raw_events):
    clean_events = []
    if not raw_events: return []
    for e in raw_events:
        evt = e.copy()
        # ASN
        if isinstance(evt.get("asn"), dict):
            evt["asn"] = evt["asn"].get("as_org") or str(evt["asn"].get("number", "Unknown"))
        # GeoIP
        if isinstance(evt.get("geoip"), dict):
            evt["geoip"] = evt.get("geoip").get("country_name") or "Unknown"
        # Alert Signature
        if "alert" in evt and isinstance(evt["alert"], dict):
            if isinstance(evt["alert"].get("signature"), dict):
                evt["alert"]["signature"] = str(evt["alert"]["signature"])
        clean_events.append(evt)
    return clean_events

# ---------------------------------------------------------
# NARRATIVE ESTESA
# ---------------------------------------------------------

def build_narrative(total, alerts, proto_counter, long_flows, high_volume, risk):
    lines = ["📘 *Executive Narrative*"]
    if alerts == 0:
        lines.append("Il traffico non presenta alert, indicando un contesto stabile.")
    elif alerts < 1000:
        lines.append("Il volume di alert è moderato e non indica attività critiche immediate.")
    else:
        lines.append("Il volume di alert è elevato e indica un contesto ad alta variabilità o potenziale rischio.")

    if proto_counter:
        top_proto, top_count = proto_counter.most_common(1)[0]
        perc = (top_count / total) * 100 if total > 0 else 0
        lines.append(f"Il traffico è dominato da {top_proto} ({perc:.1f}%), coerente con attività standard.")

    if long_flows > 20:
        lines.append("Sono presenti numerosi flussi long-lived, potenzialmente sessioni persistenti.")
    if high_volume > 5:
        lines.append("Rilevati flussi ad alto volume, possibili trasferimenti dati significativi.")

    lines.append(f"Il rischio complessivo è valutato come {risk}, basato sulle anomalie rilevate.")
    return "\n".join(lines)

# ---------------------------------------------------------
# ANALYST REPORT (DEEP DIVE)
# ---------------------------------------------------------

def build_analyst_report(events):
    from collections import Counter
    lines = ["🔬 *Deep Analyst Investigation*"]

    # 1. DNS NXDOMAIN (Case-insensitive)
    nx_domains = Counter()
    for e in events:
        if str(e.get("event_type", "")).lower() == "dns":
            dns = e.get("dns") or {}
            rcode = str(dns.get("rcode", "")).upper()
            if rcode == "NXDOMAIN":
                name = dns.get("rrname", "unknown")
                nx_domains[str(name)] += 1

    if nx_domains:
        lines.append("\n🔍 *DNS NXDOMAIN (Potenziale DGA)*")
        for dom, count in nx_domains.most_common(5):
            lines.append(f"• `{dom}` × {count}")

    # 2. TLS JA3
    ja3_ids = Counter()
    for e in events:
        if str(e.get("event_type", "")).lower() == "tls":
            tls_data = e.get("tls") or {}
            j = tls_data.get("ja3")
            if j:
                if isinstance(j, dict):
                    val = j.get("hash") or j.get("string")
                else:
                    val = str(j)
                if val: ja3_ids[str(val)] += 1
    if ja3_ids:
        lines.append("\n🔐 *TLS Fingerprinting (Top JA3)*")
        for ja3, count in ja3_ids.most_common(5):
            lines.append(f"• `{ja3[:15]}...` × {count}")

    # 3. Unusual Ports (Fallback su primo livello)
    std = {80, 443, 53, 22, 123, 161, 853, 5353, 8080, 8443}
    unusual = Counter()
    for e in events:
        port = e.get("dest_port")
        if not port:
            flow_data = e.get("flow") or {}
            port = flow_data.get("dest_port")
        if port:
            try:
                port_int = int(port)
                if port_int not in std:
                    unusual[port_int] += 1
            except (ValueError, TypeError):
                pass

    if unusual:
        lines.append("\n🔌 *Unusual Ports*")
        for p, count in unusual.most_common(5):
            lines.append(f"• Port `{p}` × {count}")

    # 4. HTTP User-Agents
    uas = Counter()
    for e in events:
        if str(e.get("event_type", "")).lower() == "http":
            ua = (e.get("http") or {}).get("http_user_agent")
            if ua: uas[str(ua)] += 1
    if uas:
        lines.append("\n🌐 *Top User-Agents*")
        for ua, count in uas.most_common(3):
            lines.append(f"• `{ua[:40]}...` × {count}")

    return "\n".join(lines)

# ---------------------------------------------------------
# MAIN DASHBOARD (Per /stats e /statsexec)
# ---------------------------------------------------------

def handle_stats(compact=False):
    raw = load_events()
    if not raw: return "_Nessun dato._"
    events = sanitize_events(raw)
    
    total = len(events)
    alerts = sum(1 for e in events if e.get("event_type") == "alert")
    flows = sum(1 for e in events if e.get("event_type") == "flow")
    proto_counter = Counter(e.get("proto") for e in events if e.get("proto"))
    category_counter = Counter(e.get("alert", {}).get("category") for e in events if e.get("alert", {}).get("category"))
    
    long_flows = sum(1 for e in events if e.get("event_type") == "flow" and e.get("flow", {}).get("age", 0) > 300)
    high_vol = sum(1 for e in events if e.get("event_type") == "flow" and (e.get("flow", {}).get("bytes_toserver", 0) + e.get("flow", {}).get("bytes_toclient", 0)) > 5_000_000)
    
    risk = "CRITICAL" if alerts > 500 else "HIGH" if alerts > 50 else "MEDIUM" if alerts > 0 else "LOW"
    SEP = "━━━━━━━━━━━━━━━━━━━━━━━━━━"

    lines = ["📊 *Network Stats — Suricata Overview*\n"]
    lines.append(f"• Totale eventi: `{total:,}`")
    lines.append(f"• Alert: `{alerts:,}`")
    lines.append(f"• Flow: `{flows:,}`")
    lines.append(f"• Rischio globale: {risk_badge(risk)} {risk}")
    lines.append(SEP)

    ts = top_signature(events)
    if ts:
        lines.append("🔝 *Top Signature*")
        for s, c in ts[:5]: lines.append(f"• {str(s)[:45]} × {c:,}")
        lines.append(SEP)

    if category_counter:
        lines.append("🏷️ *Classi*")
        for cat, count in category_counter.most_common(5): lines.append(f"• {cat} × {count:,}")
        lines.append(SEP)

    if proto_counter:
        lines.append("🌐 *Protocolli*")
        max_p = max(proto_counter.values())
        for p, c in proto_counter.most_common(5): lines.append(f"{p:<10} {ascii_bar(c, max_p)} {c:,}")
        lines.append(SEP)

    lines.append("🌍 *Top IP*")
    for ip, c in top_ip(events)[:5]: lines.append(f"• {ip} × {c:,}")
    lines.append(SEP)

    lines.append("⚠️ *Flow Anomalies*")
    lines.append(f"• Long-lived flows: `{long_flows}`")
    lines.append(f"• High-volume flows: `{high_vol}`")
    lines.append(SEP + "\n")

    lines.append(build_narrative(total, alerts, proto_counter, long_flows, high_vol, risk))
    return "\n".join(lines)

# ---------------------------------------------------------
# WRAPPERS
# ---------------------------------------------------------

def handle_stats_exec():
    return handle_stats()

def handle_stats_analyst():
    raw = load_events()
    events = sanitize_events(raw)
    header = "🕵️‍♂️ *SURICATA ANALYST REPORT*\n" + "━" * 15 + "\n"
    return header + build_analyst_report(events)
