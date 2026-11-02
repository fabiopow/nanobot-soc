from datetime import datetime, timedelta
import ipaddress

from modules.intelligence import load_events
from modules.suri_classifier import classify_signature
from modules.correlation import correlate_ip
from modules.intel_basic import lookup_asn, lookup_whois, detect_ioc
# # Import rimosso


MITRE_MAP = {
    "ET SCAN": ("TA0007", "T1046", "Network Service Scanning"),
    "Nmap": ("TA0007", "T1046", "Network Service Scanning"),
    "FTP Brute-Force": ("TA0006", "T1110", "Brute Force"),
    "Brute Force": ("TA0006", "T1110", "Brute Force"),
    "JA3 Hash": ("TA0005", "T1071", "Application Layer Protocol"),
    "Telegram API": ("TA0011", "T1102", "Web Service"),
    "TLS invalid record type": ("TA0005", "T1071", "Application Layer Protocol"),
    "DNS Query": ("TA0007", "T1046", "Discovery / DNS"),
    "Adware": ("TA0005", "T1204", "User Execution"),
}

def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except Exception:
        return False


def _parse_time_window(token: str):
    try:
        if token.endswith("m"):
            return timedelta(minutes=int(token[:-1]))
        if token.endswith("h"):
            return timedelta(hours=int(token[:-1]))
        if token.endswith("d"):
            return timedelta(days=int(token[:-1]))
    except Exception:
        return None
    return None


def _parse_timestamp(ts: str):
    if not ts:
        return None
    try:
        if "+" in ts and ts.endswith("0000"):
            ts = ts[:-5]
        return datetime.fromisoformat(ts)
    except Exception:
        return None

def compute_confidence_score(alerts, suspicious, total):
    if total == 0:
        return 0.0

    alert_ratio = alerts / total
    suspicious_ratio = suspicious / total

    # modello semplice e credibile
    score = 1 - (alert_ratio * 0.5) - (suspicious_ratio * 0.5)

    # clamp tra 0 e 1
    if score < 0:
        score = 0
    if score > 1:
        score = 1

    return round(score, 2)

# ---------------------------------------------------------
# EXECUTIVE SUMMARY
# ---------------------------------------------------------

def _build_executive_summary(target, events):
    total = len(events)
    alerts = sum(1 for e in events if e.get("event_type") == "alert")

    class_count = {}
    for e in events:
        sig = str(e.get("signature", "") or "")
        cls = classify_signature(sig) or "Unclassified"
        class_count[cls] = class_count.get(cls, 0) + 1

    suspicious = class_count.get("suspicious", 0)
    suspicious_ratio = suspicious / total if total else 0

    if alerts > 200 or suspicious_ratio > 0.10:
        risk = "High"
    elif alerts > 50:
        risk = "Medium"
    else:
        risk = "Low"

    lines = []
    lines.append("🧭 *Executive Summary*")
    lines.append(f"- Risk Score: *{risk}*")
    lines.append(f"- Eventi totali: `{total}`")
    lines.append(f"- Alert: `{alerts}`")
    lines.append(f"- Suspicious ratio: `{suspicious_ratio:.2%}`")
    confidence = compute_confidence_score(alerts, suspicious, total)
    lines.append(f"- Confidence Score: *{confidence}*")

    return "\n".join(lines)


# ---------------------------------------------------------
# TOP ANALYTICS
# ---------------------------------------------------------

def _build_top_analytics(events):
    proto_count = {}
    class_count = {}
    sig_count = {}

    for e in events:
        proto = str(e.get("app_proto", "") or "unknown")
        proto_count[proto] = proto_count.get(proto, 0) + 1

        sig = str(e.get("signature", "") or "")
        sig_count[sig] = sig_count.get(sig, 0) + 1

        cls = classify_signature(sig) or "Unclassified"
        class_count[cls] = class_count.get(cls, 0) + 1

    lines = ["\n📊 *Top Analytics*"]

    lines.append("\n🔹 Protocolli:")
    for p, c in sorted(proto_count.items(), key=lambda x: x[1], reverse=True)[:5]:
        lines.append(f"- `{p}` → `{c}` eventi")

    lines.append("\n🔹 Classi signature:")
    for c, n in sorted(class_count.items(), key=lambda x: x[1], reverse=True)[:5]:
        lines.append(f"- `{c}` → `{n}` eventi")

    lines.append("\n🔹 Signature:")
    for s, n in sorted(sig_count.items(), key=lambda x: x[1], reverse=True)[:5]:
        lines.append(f"- `{s}` → `{n}` eventi")

    return "\n".join(lines)


# ---------------------------------------------------------
# MITRE
# ---------------------------------------------------------

def _build_mitre(events):
    buckets = {}

    for e in events:
        sig = str(e.get("signature", "") or "")
        for pattern, (tactic, technique, desc) in MITRE_MAP.items():
            if pattern.lower() in sig.lower():
                key = (tactic, technique, desc)
                if key not in buckets:
                    buckets[key] = {"count": 0, "sigs": {}}
                buckets[key]["count"] += 1
                buckets[key]["sigs"][sig] = buckets[key]["sigs"].get(sig, 0) + 1

    if not buckets:
        return "\n🧩 *MITRE ATT&CK*: nessuna mappatura disponibile."

    lines = ["\n🧩 *MITRE ATT&CK*"]

    for (tactic, technique, desc), data in sorted(buckets.items(), key=lambda x: x[1]["count"], reverse=True):
        lines.append(f"\n`{tactic}` / `{technique}` — {desc}")
        for sig, cnt in sorted(data["sigs"].items(), key=lambda x: x[1], reverse=True)[:5]:
            lines.append(f"- `{sig}` → `{cnt}` eventi")

    return "\n".join(lines)


# ---------------------------------------------------------
# MINI TIMELINE
# ---------------------------------------------------------

def _build_mini_timeline(events, limit=15):
    subset = events[-limit:]
    lines = ["\n🕒 *Mini Timeline*"]

    for e in subset:
        ts = e.get("timestamp", "")
        src = e.get("src_ip", "")
        dst = e.get("dest_ip", "")
        # ESTRAZIONE SICURA DELLE PORTE E PROTOCOLLO (5-TUPLE)
        sport = e.get("src_port") or "?"
        dport = e.get("dst_port") or "?"
        proto = e.get("app_proto") or e.get("protocol") or "TCP"
        
        sig = str(e.get("signature", "") or "")
        if len(sig) > 60: # Ridotto leggermente per far spazio alle porte
            sig = sig[:57] + "..."
            
        # FORMATO AGGIORNATO: Timestamp | Proto SrcIP:Port -> DstIP:Port | Signature
        flow_str = f"{proto} {src}:{sport}→{dst}:{dport}"
        lines.append(f"- {ts} | {flow_str} | {sig}")

    return "\n".join(lines)


# ---------------------------------------------------------
# IOC + WHOIS + ASN
# ---------------------------------------------------------

def _build_ioc_section(target):
    if not _is_ip(target):
        return ""

    asn = lookup_asn(target)
    whois = lookup_whois(target)
    ioc = detect_ioc(target)

    lines = ["\n🧪 *IOC Intelligence*"]

    lines.append(f"- ASN: `{asn}`")
    lines.append(f"- WHOIS: `{whois}`")
    lines.append(f"- IOC: `{ioc}`")

    return "\n".join(lines)


# ---------------------------------------------------------
# HANDLER
# ---------------------------------------------------------

def summary_enterprise(parts):
    if len(parts) < 2:
        return "Uso: `/summary <ip|signature> [filtri]`"

    args = parts[1:]

    events = load_events()
    events = sorted(events, key=lambda e: e.get("timestamp", ""))

    # -------------------------------
    # PATCH: parsing corretto target
    # -------------------------------
    if args[0].lower() in ("signature", "sig") and len(args) > 1:
        target = args[1].replace("_", " ")
    else:
        target = args[0]

    # -------------------------------
    # Filtering
    # -------------------------------
    if _is_ip(target):
        filtered = [e for e in events if e.get("src_ip") == target or e.get("dest_ip") == target]
    else:
        filtered = [e for e in events if target.lower() in str(e.get("signature", "")).lower()]

    if not filtered:
        return f"_Nessun evento trovato per `{target}`._"

    header = f"📌 *Summary per* `{target}`\nEventi: `{len(filtered)}`"

    # ---------------------------------------------------------
    # ASN BLOCK (solo se target è un IP)
    # ---------------------------------------------------------
    asn_block = ""
    asn = None
    if _is_ip(target):
        from modules.asn import asn_lookup
        asn = asn_lookup(target)
        if asn:
            lines = []
            lines.append("\n🏢 *ASN*")
            lines.append(f"- ASN: `{asn.get('asn', 'N/A')}` ({asn.get('org', 'N/A')})")
            lines.append(f"- Country: `{asn.get('country', 'N/A')}`")
            lines.append(f"- Infrastruttura: `{asn.get('infrastructure', 'N/A')}`")
            lines.append(f"- Note: {asn.get('narrative', 'N/A')}")
            asn_block = "\n".join(lines)

    # ---------------------------------------------------------
    # OSINT ENTERPRISE+ (da modules/osint.py)
    # ---------------------------------------------------------
    osint_block = ""
    if _is_ip(target):
        try:
            from modules.osint import osint_lookup
            osint_raw = osint_lookup(target, {
                "signatures": {},
                "destinations": {},
                "classes": {},
                "alerts": len([e for e in filtered if e.get("event_type") == "alert"]),
                "total": len(filtered),
            })
        except Exception:
            osint_raw = {}

        if osint_raw:
            lines = []
            lines.append("\n🌐 *OSINT Profile*")
            lines.append(f"- Badge: {osint_raw.get('color', '')} {osint_raw.get('badge', 'N/A')}")
            lines.append(f"- Confidence: `{osint_raw.get('confidence', 'N/A')}`")
            lines.append(f"- Infrastructure: `{osint_raw.get('infrastructure', 'UNKNOWN')}`")
            lines.append(f"- Risk: `{osint_raw.get('risk_label', 'N/A')}`")

            summary_text = osint_raw.get("summary", "")
            if summary_text:
                lines.append(f"\n📝 *OSINT Summary*\n{summary_text}")

            osint_block = "\n".join(lines)
    # ---------------------------------------------------------
    # 🌐 OSINT NARRATIVE (Enterprise+)
    # ---------------------------------------------------------
    osint_narrative_block = ""
    try:
        narrative = ["\n📝 *OSINT Narrative*"]

        alerts = len([e for e in filtered if e.get("event_type") == "alert"])
        total = len(filtered)
        suspicious = len([e for e in filtered if classify_signature(str(e.get("signature",""))) == "suspicious"])
        suspicious_ratio = suspicious / total if total else 0

        # Volume
        if total > 2000:
            narrative.append("- Volume molto elevato → possibile attività automatizzata o scanning massivo.")
        elif total > 500:
            narrative.append("- Volume moderato → attività ricorrente o endpoint molto attivo.")
        else:
            narrative.append("- Volume contenuto → traffico nella norma.")

        # Suspicious ratio
        if suspicious_ratio > 0.20:
            narrative.append("- Alta densità di eventi *sospetti* → pattern anomalo persistente.")
        elif suspicious_ratio > 0.10:
            narrative.append("- Presenza significativa di eventi sospetti.")
        else:
            narrative.append("- Bassa densità di eventi sospetti.")

        # ASN
        if asn:
            infra = asn.get("infrastructure", "UNKNOWN")
            if infra == "CLOUD":
                narrative.append("- Infrastruttura cloud multi‑tenant → alta variabilità del traffico.")
            elif infra == "HOSTING":
                narrative.append("- Infrastruttura hosting → possibile automazione o bot.")
            elif infra == "RESIDENTIAL":
                narrative.append("- IP residenziale → possibile endpoint reale.")

        osint_narrative_block = "\n".join(narrative)

    except Exception:
        osint_narrative_block = ""
    # ---------------------------------------------------------
    # 🎯 THREAT ACTOR LIKELIHOOD
    # ---------------------------------------------------------
    threat_block = ""
    threat_category = None
    threat_confidence = None
    threat_score_internal = 0
    threat_has_dga = False
    threat_high_ja3_var = False
    threat_has_dns_long = False
    threat_related_ips = []

    try:
        ta_lines = ["\n🎯 *Threat Actor Likelihood*"]

        score = 0
        indicators = []

        # Volume
        if total > 2000:
            score += 2
            indicators.append("volume molto elevato")
        elif total > 500:
            score += 1
            indicators.append("volume moderato")

        # Suspicious ratio
        if suspicious_ratio > 0.20:
            score += 2
            indicators.append("alta densità di eventi sospetti")
        elif suspicious_ratio > 0.10:
            score += 1
            indicators.append("presenza significativa di eventi sospetti")

        # ASN infrastructure
        if asn:
            infra = asn.get("infrastructure", "UNKNOWN")
            if infra == "HOSTING":
                score += 2
                indicators.append("infrastruttura hosting")
            elif infra == "CLOUD":
                score += 1
                indicators.append("infrastruttura cloud multi‑tenant")
            elif infra == "RESIDENTIAL":
                indicators.append("IP residenziale")

        # DGA
        dga_hits = [e for e in filtered if "DGA" in str(e.get("signature", "")).upper()]
        if dga_hits:
            score += 2
            indicators.append("pattern DGA rilevati")
            threat_has_dga = True

        # JA3 variability
        ja3_values = [e.get("ja3") for e in filtered if e.get("ja3")]
        if ja3_values and len(set(ja3_values)) > 10:
            score += 2
            indicators.append("alta variabilità JA3")
            threat_high_ja3_var = True

        # DNS anomalies
        dns_events = [e for e in filtered if e.get("app_proto") == "dns"]
        long_queries = [e for e in dns_events if len(str(e.get("dns_query", ""))) > 50]
        if long_queries:
            score += 1
            indicators.append("query DNS molto lunghe")
            threat_has_dns_long = True

        # Correlazioni multi‑IP
        try:
            related = correlate_ip(target)
        except Exception:
            related = []
        if related:
            score += 2
            indicators.append("correlazioni multi‑IP rilevate")
            threat_related_ips = related

        # Categoria attore
        if score >= 7:
            category = "Botnet / Malware Automation"
        elif score >= 5:
            category = "Automated Scanner / Recon"
        elif score >= 3:
            category = "Suspicious Automation"
        else:
            category = "Likely Benign / Cloud Noise"

        # Confidenza (0–100)
        confidence = min(100, 40 + score * 8)

        threat_category = category
        threat_confidence = confidence
        threat_score_internal = score

        ta_lines.append(f"- Categoria più probabile: `{category}`")
        ta_lines.append(f"- Confidenza: `{confidence}/100`")

        if indicators:
            ta_lines.append("- Indicatori chiave:")
            for ind in indicators:
                ta_lines.append(f"  • {ind}")

        threat_block = "\n".join(ta_lines)

    except Exception:
        threat_block = ""
    # ---------------------------------------------------------
    # 🏷️ THREAT ACTOR BADGE
    # ---------------------------------------------------------
    threat_badge_block = ""
    try:
        if threat_category:
            if "Botnet" in threat_category:
                badge = "🔥 BOTNET"
            elif "Scanner" in threat_category:
                badge = "🛰️ SCANNER"
            elif "Automation" in threat_category:
                badge = "🤖 AUTOMATION"
            else:
                badge = "🌥️ CLOUD NOISE"

            threat_badge_block = f"\n🏷️ *Threat Actor Badge*: {badge}"
    except Exception:
        threat_badge_block = ""

    # ---------------------------------------------------------
    # 📖 THREAT ACTOR NARRATIVE AVANZATA
    # ---------------------------------------------------------
    threat_narrative_block = ""
    try:
        if threat_category:
            lines = ["\n📖 *Threat Actor Narrative*"]

            if "Botnet" in threat_category:
                lines.append("- Il pattern osservato è coerente con attività automatizzate tipiche di botnet distribuite.")
            elif "Scanner" in threat_category:
                lines.append("- Il comportamento suggerisce attività di scanning o reconnaissance automatizzata.")
            elif "Automation" in threat_category:
                lines.append("- Il traffico indica automazione non banale, potenzialmente legata a script o servizi schedulati.")
            else:
                lines.append("- Il traffico appare compatibile con rumore di fondo o attività cloud generica.")

            if suspicious_ratio > 0.20:
                lines.append("- La densità elevata di eventi sospetti rafforza l’ipotesi di attività malevola strutturata.")
            elif suspicious_ratio > 0.10:
                lines.append("- La presenza significativa di eventi sospetti merita monitoraggio continuativo.")
            else:
                lines.append("- La bassa densità di eventi sospetti riduce la probabilità di attività ostile mirata.")

            if asn:
                infra = asn.get("infrastructure", "UNKNOWN")
                if infra == "CLOUD":
                    lines.append("- L’uso di infrastruttura cloud multi‑tenant è coerente con infrastrutture flessibili e facilmente ruotabili.")
                elif infra == "HOSTING":
                    lines.append("- L’hosting provider suggerisce possibile utilizzo di server dedicati o VPS per automazione.")
                elif infra == "RESIDENTIAL":
                    lines.append("- La natura residenziale dell’IP suggerisce un endpoint reale potenzialmente compromesso.")

            if threat_related_ips:
                lines.append(f"- Le correlazioni multi‑IP indicano un possibile cluster operativo ({len(threat_related_ips)} IP correlati).")

            threat_narrative_block = "\n".join(lines)
    except Exception:
        threat_narrative_block = ""

    # ---------------------------------------------------------
    # 🧠 THREAT BEHAVIOR ENGINE
    # ---------------------------------------------------------
    threat_behavior_block = ""
    try:
        lines = ["\n🧠 *Threat Behavior*"]

        # Pattern di volume
        if total > 5000:
            lines.append("- Pattern di volume: `High-volume automation`")
        elif total > 1000:
            lines.append("- Pattern di volume: `Recurring automated traffic`")
        else:
            lines.append("- Pattern di volume: `Low/medium intensity`")

        # JA3
        ja3_values = [e.get("ja3") for e in filtered if e.get("ja3")]
        uniq_ja3 = len(set(ja3_values)) if ja3_values else 0
        if uniq_ja3 > 10:
            lines.append(f"- JA3: `Highly variable` → `{uniq_ja3}` fingerprint diversi")
        elif uniq_ja3 > 0:
            lines.append(f"- JA3: `Limited variability` → `{uniq_ja3}` fingerprint")
        else:
            lines.append("- JA3: `Not observed`")

        # DNS
        dns_events = [e for e in filtered if e.get("app_proto") == "dns"]
        if dns_events:
            long_queries = [e for e in dns_events if len(str(e.get("dns_query", ""))) > 50]
            if long_queries:
                lines.append(f"- DNS: `High-entropy / long queries` → `{len(long_queries)}` eventi")
            else:
                lines.append("- DNS: `Standard query patterns`")
        else:
            lines.append("- DNS: `No significant DNS activity`")

        # Correlazioni
        if threat_related_ips:
            lines.append(f"- Correlazioni: `Multi-IP` → `{len(threat_related_ips)}` IP correlati")
        else:
            lines.append("- Correlazioni: `Isolated activity`")

        threat_behavior_block = "\n".join(lines)
    except Exception:
        threat_behavior_block = ""

    # ---------------------------------------------------------
    # 🧩 THREAT CLUSTER CORRELATION ENGINE
    # ---------------------------------------------------------
    threat_cluster_block = ""
    try:
        if threat_related_ips:
            lines = ["\n🧩 *Threat Cluster Correlation*"]
            # Cluster ID semplice e leggibile
            cluster_id = f"CL-{str(abs(hash(target)) % 10000).zfill(4)}"
            lines.append(f"- Cluster ID: `{cluster_id}`")
            lines.append(f"- IP correlati: `{len(threat_related_ips)}`")

            sample = threat_related_ips[:5]
            lines.append("- Campione IP correlati:")
            for r in sample:
                ip = r.get("ip", "N/A")
                reason = r.get("reason", "correlazione rilevata")
                lines.append(f"  • `{ip}` → {reason}")

            threat_cluster_block = "\n".join(lines)
    except Exception:
        threat_cluster_block = ""

    # ---------------------------------------------------------
    # 🎚️ THREAT SCORE 0–100
    # ---------------------------------------------------------
    threat_score_block = ""
    try:
        # Base sullo score interno + suspicious ratio
        base = threat_score_internal * 10
        susp_component = int(min(30, suspicious_ratio * 100 * 0.3))
        anomaly_bonus = 0
        if threat_has_dga:
            anomaly_bonus += 10
        if threat_high_ja3_var:
            anomaly_bonus += 10
        if threat_has_dns_long:
            anomaly_bonus += 5

        threat_score_100 = max(0, min(100, 20 + base + susp_component + anomaly_bonus))

        lines = ["\n🎚️ *Threat Score*"]
        lines.append(f"- Punteggio complessivo: `{threat_score_100}/100`")
        lines.append(f"- Componenti: base={base}, suspicious={susp_component}, anomaly_bonus={anomaly_bonus}")

        threat_score_block = "\n".join(lines)
    except Exception:
        threat_score_block = ""

    # ---------------------------------------------------------
    # 🧨 KILL CHAIN POSITIONING
    # ---------------------------------------------------------
    killchain_block = ""
    try:
        phase = "Background / Noise"
        reasons = []

        if threat_has_dga or threat_high_ja3_var:
            phase = "Command & Control"
            reasons.append("DGA/JA3 anomalo")
        elif suspicious_ratio > 0.20 and threat_related_ips:
            phase = "Reconnaissance / Lateral Movement"
            reasons.append("alta densità sospetti + correlazioni multi‑IP")
        elif suspicious_ratio > 0.10:
            phase = "Reconnaissance"
            reasons.append("presenza significativa di eventi sospetti")
        elif total > 1000:
            phase = "Initial Access / Scanning"
            reasons.append("volume elevato")

        lines = ["\n🧨 *Kill Chain Positioning*"]
        lines.append(f"- Fase più probabile: `{phase}`")
        if reasons:
            lines.append("- Indicatori chiave:")
            for r in reasons:
                lines.append(f"  • {r}")

        killchain_block = "\n".join(lines)
    except Exception:
        killchain_block = ""

    # ---------------------------------------------------------
    # 🎭 THREAT ACTOR ATTRIBUTION (LIGHT)
    # ---------------------------------------------------------
    threat_attribution_block = ""
    try:
        lines = ["\n🎭 *Threat Actor Attribution*"]

        family = "Unknown"
        reason = []

        # Mirai-like botnet (DNS DynDNS + correlazioni + volume + suspicious)
        if (
            threat_category == "Botnet / Malware Automation"
            and suspicious_ratio > 0.20
            and threat_related_ips
            and any("ddns" in str(e.get("signature","")).lower() for e in filtered)
        ):
            family = "DNS-based Botnet Activity (Mirai-like)"
            reason.append("DNS DynDNS")
            reason.append("correlazioni multi-IP")
            reason.append("volume elevato")
            reason.append("densità sospetti elevata")

        # Cloud automation / API abuse
        elif (
            threat_category in ("Automated Scanner / Recon", "Suspicious Automation")
            and asn and asn.get("infrastructure") == "CLOUD"
        ):
            family = "Cloud Automation / API Abuse"
            reason.append("infrastruttura cloud multi-tenant")
            reason.append("pattern di scanning ricorrente")

        # Endpoint compromesso
        elif (
            asn and asn.get("infrastructure") == "RESIDENTIAL"
            and suspicious_ratio > 0.10
        ):
            family = "Compromised Endpoint"
            reason.append("IP residenziale")
            reason.append("densità sospetti elevata")

        # Generic automation fallback
        elif threat_category == "Suspicious Automation":
            family = "Generic Automation"
            reason.append("pattern di automazione non banale")

        lines.append(f"- Probabile famiglia: `{family}`")

        if reason:
            lines.append("- Motivazione:")
            for r in reason:
                lines.append(f"  • {r}")

        threat_attribution_block = "\n".join(lines)

    except Exception:
        threat_attribution_block = ""

    # ---------------------------------------------------------
    # 🧾 EXECUTIVE THREAT SUMMARY
    # ---------------------------------------------------------
    threat_summary_block = ""
    try:
        lines = ["\n🧾 *Executive Threat Summary*"]

        # Sintesi basata su categoria
        if threat_category == "Botnet / Malware Automation":
            lines.append("Il traffico mostra indicatori forti di automazione malevola coerente con botnet distribuite.")
        elif threat_category == "Automated Scanner / Recon":
            lines.append("Il comportamento osservato è compatibile con attività di scanning o reconnaissance automatizzata.")
        elif threat_category == "Suspicious Automation":
            lines.append("Il traffico suggerisce automazione non banale, potenzialmente legata a script o servizi schedulati.")
        else:
            lines.append("Il traffico appare compatibile con rumore di fondo o attività cloud generica.")

        # Suspicious ratio
        if suspicious_ratio > 0.20:
            lines.append("La densità elevata di eventi sospetti indica un pattern anomalo persistente.")
        elif suspicious_ratio > 0.10:
            lines.append("La presenza significativa di eventi sospetti richiede monitoraggio continuativo.")

        # Correlazioni
        if threat_related_ips:
            lines.append(f"Sono state rilevate correlazioni multi-IP che suggeriscono un cluster operativo attivo ({len(threat_related_ips)} IP correlati).")

        # Kill chain
        lines.append("La fase della kill chain più probabile è stata identificata nel blocco dedicato.")

        # Chiusura elegante
        lines.append("In sintesi, il target presenta un profilo di rischio elevato con indicatori coerenti con attività automatizzata malevola.")

        threat_summary_block = "\n".join(lines)

    except Exception:
        threat_summary_block = ""

    # ---------------------------------------------------------
    # 🗺️ THREAT HEATMAP (ASCII)
    # ---------------------------------------------------------
    threat_heatmap_block = ""
    try:
        from collections import Counter

        # Heatmap per protocolli (fix: None → "unknown")
        proto_list = [str(e.get("app_proto") or "unknown") for e in filtered]
        proto_count = Counter(proto_list)

        lines = ["\n🗺️ *Threat Heatmap (Protocolli)*"]

        # Normalizzazione barra
        max_count = max(proto_count.values()) if proto_count else 1
        scale = max(1, max_count // 40)

        for proto, count in proto_count.most_common(6):
            bar = "█" * max(1, count // scale)
            lines.append(f"- {proto:<8} {bar} ({count})")

        threat_heatmap_block = "\n".join(lines)

    except Exception:
        threat_heatmap_block = ""

    # ---------------------------------------------------------
    # 🕒 THREAT TIMELINE AVANZATA
    # ---------------------------------------------------------
    threat_timeline_block = ""
    try:
        lines = ["\n🕒 *Threat Timeline (Indicatori di Minaccia)*"]

        threat_events = []
        for e in filtered:
            sig = str(e.get("signature", "")).lower()
            ts = e.get("timestamp", "")
            reason = []

            if "dga" in sig:
                reason.append("DGA")
            if "ddns" in sig:
                reason.append("DynDNS")
            if e.get("ja3") and len(set([ev.get("ja3") for ev in filtered if ev.get("ja3")])) > 10:
                reason.append("JA3 variabile")
            if e.get("app_proto") == "dns" and len(str(e.get("dns_query", ""))) > 50:
                reason.append("DNS lungo")

            if reason:
                threat_events.append((ts, ", ".join(reason), sig[:60] + ("..." if len(sig) > 60 else "")))

        if not threat_events:
            lines.append("- Nessun indicatore di minaccia rilevante nella timeline.")
        else:
            for ts, why, sig in threat_events[-20:]:
                lines.append(f"- {ts} | {why} | {sig}")

        threat_timeline_block = "\n".join(lines)

    except Exception:
        threat_timeline_block = ""

    # ---------------------------------------------------------
    # 🧬 THREAT PATTERN FINGERPRINT
    # ---------------------------------------------------------
    threat_fingerprint_block = ""
    try:
        import hashlib

        fp_components = [
            threat_category or "",
            str(total),
            f"{suspicious_ratio:.4f}",
            "JA3VAR" if threat_high_ja3_var else "JA3STABLE",
            "DNSLONG" if threat_has_dns_long else "DNSNORMAL",
            f"REL{len(threat_related_ips)}",
        ]

        fp_raw = "|".join(fp_components)
        fp_hash = hashlib.sha1(fp_raw.encode()).hexdigest()[:12].upper()

        lines = ["\n🧬 *Threat Pattern Fingerprint*"]
        lines.append(f"- Fingerprint: `{fp_hash}`")
        lines.append(f"- Componenti: `{fp_raw}`")

        threat_fingerprint_block = "\n".join(lines)

    except Exception:
        threat_fingerprint_block = ""


    # ---------------------------------------------------------
    # 🎯 THREAT CONFIDENCE BADGE
    # ---------------------------------------------------------
    threat_confidence_badge_block = ""
    try:
        if threat_confidence is not None:
            if threat_confidence >= 80:
                badge = "🟥 HIGH"
            elif threat_confidence >= 50:
                badge = "🟧 MEDIUM"
            else:
                badge = "🟩 LOW"

            threat_confidence_badge_block = f"\n🎯 *Threat Confidence:* {badge}"
    except Exception:
        threat_confidence_badge_block = ""

    # ---------------------------------------------------------
    # 📚 THREAT STORYLINE
    # ---------------------------------------------------------
    threat_storyline_block = ""
    try:
        lines = ["\n📚 *Threat Storyline*"]

        if threat_category == "Botnet / Malware Automation":
            lines.append("Nel periodo analizzato, il target ha generato un volume anomalo di traffico con pattern coerenti con botnet distribuite.")
        elif threat_category == "Automated Scanner / Recon":
            lines.append("Il traffico mostra un comportamento tipico di attività di scanning automatizzato.")
        elif threat_category == "Suspicious Automation":
            lines.append("Il traffico suggerisce automazione non banale, potenzialmente orchestrata da script o servizi schedulati.")
        else:
            lines.append("Il traffico appare compatibile con rumore di fondo o attività cloud generica.")

        if threat_related_ips:
            lines.append(f"Sono state rilevate correlazioni multi-IP che indicano un possibile cluster operativo ({len(threat_related_ips)} IP correlati).")

        if suspicious_ratio > 0.20:
            lines.append("La densità elevata di eventi sospetti indica un comportamento persistente e coordinato.")

        if threat_has_dns_long:
            lines.append("Sono state osservate query DNS lunghe o ad alta entropia, potenzialmente indicative di meccanismi di evasione.")

        threat_storyline_block = "\n".join(lines)

    except Exception:
        threat_storyline_block = ""

    # ---------------------------------------------------------
    # 🧑‍💻 ANALYST COMMENTARY
    # ---------------------------------------------------------
    analyst_commentary_block = ""
    try:
        lines = ["\n🧑‍💻 *Analyst Commentary*"]

        if suspicious_ratio > 0.20:
            lines.append("Il livello di eventi sospetti è significativamente superiore alla norma e richiede attenzione immediata.")
        else:
            lines.append("La densità di eventi sospetti è moderata ma merita monitoraggio continuativo.")

        if threat_related_ips:
            lines.append("Le correlazioni multi-IP suggeriscono che il comportamento non è isolato ma parte di un cluster più ampio.")

        if threat_high_ja3_var:
            lines.append("La variabilità JA3 indica potenziale rotazione di moduli TLS o evasione attiva.")
        else:
            lines.append("La stabilità JA3 suggerisce un modulo di comunicazione relativamente costante.")

        if asn and asn.get("infrastructure") == "CLOUD":
            lines.append("L'uso di infrastruttura cloud multi-tenant è coerente con botnet moderne e servizi automatizzati.")

        analyst_commentary_block = "\n".join(lines)

    except Exception:
        analyst_commentary_block = ""

    # ---------------------------------------------------------
    # 🌍 THREAT CONTEXT
    # ---------------------------------------------------------
    threat_context_block = ""
    try:
        lines = ["\n🌍 *Threat Context*"]

        if threat_category == "Botnet / Malware Automation":
            lines.append("Le botnet basate su DNS dinamico sono comunemente utilizzate per scanning distribuito, C2 e propagazione di malware IoT.")
        elif threat_category == "Automated Scanner / Recon":
            lines.append("Le attività di reconnaissance automatizzata sono spesso precursori di tentativi di intrusione o enumerazione di servizi.")
        elif threat_category == "Suspicious Automation":
            lines.append("Le automazioni sospette possono indicare script malevoli, servizi compromessi o attività di probing.")
        else:
            lines.append("Il comportamento osservato rientra nelle tipiche attività di rumore cloud.")

        if threat_related_ips:
            lines.append("La presenza di correlazioni multi-IP è coerente con infrastrutture distribuite o cluster operativi coordinati.")

        if threat_score_internal >= 6:
            lines.append("Il livello di rischio complessivo è coerente con minacce attive e strutturate.")

        threat_context_block = "\n".join(lines)

    except Exception:
        threat_context_block = ""

    # ---------------------------------------------------------
    # 🔗 THREAT PATTERN MATCHING ENGINE
    # ---------------------------------------------------------
    threat_pattern_matching_block = ""
    try:
        import json
        import os

        db_path = "data/fingerprint_db.json"

        # Se il DB non esiste, crealo
        if not os.path.exists("data"):
            os.makedirs("data")

        if not os.path.isfile(db_path):
            with open(db_path, "w") as f:
                json.dump({}, f)

        # Carica DB
        with open(db_path, "r") as f:
            fp_db = json.load(f)

        # Funzione di similarità semplice (levenshtein-like)
        def similarity(a, b):
            matches = sum(1 for x, y in zip(a, b) if x == y)
            return matches / max(len(a), len(b))

        similarities = []
        for ip, fp in fp_db.items():
            score = similarity(fp, fp_raw)
            if score >= 0.40:  # soglia di correlazione
                similarities.append((ip, fp, score))

        # Salva fingerprint corrente nel DB
        fp_db[target] = fp_raw
        with open(db_path, "w") as f:
            json.dump(fp_db, f, indent=4)

        # Costruisci blocco output
        lines = ["\n🔗 *Threat Pattern Matching*"]

        if not similarities:
            lines.append("Nessun pattern simile trovato nel database locale.")
        else:
            lines.append("Pattern simili rilevati:")
            for ip, fp, score in sorted(similarities, key=lambda x: x[2], reverse=True)[:5]:
                lines.append(f"- `{ip}` → Similarità: `{score:.2f}`")

        threat_pattern_matching_block = "\n".join(lines)

    except Exception as e:
        threat_pattern_matching_block = f"\n🔗 *Threat Pattern Matching*\nErrore: {e}"
    # ---------------------------------------------------------
    # 🧬 THREAT FAMILY ENGINE
    # ---------------------------------------------------------
    threat_family_engine_block = ""
    try:
        import json
        import os

        fam_db_path = "data/threat_families.json"

        if not os.path.exists("data"):
            os.makedirs("data")

        if not os.path.isfile(fam_db_path):
            with open(fam_db_path, "w") as f:
                json.dump({}, f)

        with open(fam_db_path, "r") as f:
            fam_db = json.load(f)

        # Regole base per famiglia comportamentale
        family_key = []

        if threat_category:
            family_key.append(threat_category)

        if threat_has_dns_long or "DynDNS" in "\n".join(threat_timeline_block.splitlines()):
            family_key.append("DNS-DYN")

        if threat_high_ja3_var:
            family_key.append("JA3-VAR")
        else:
            family_key.append("JA3-STABLE")

        if len(threat_related_ips) >= 2:
            family_key.append("CLUSTERED")

        if suspicious_ratio >= 0.20:
            family_key.append("HIGH-SUSP")

        if threat_score_internal >= 7:
            family_key.append("HIGH-RISK")

        family_id = "|".join(family_key) if family_key else "GENERIC"

        # Aggiorna DB famiglie
        if family_id not in fam_db:
            fam_db[family_id] = {
                "label": family_id,
                "members": [],
            }

        if target not in fam_db[family_id]["members"]:
            fam_db[family_id]["members"].append(target)

        with open(fam_db_path, "w") as f:
            json.dump(fam_db, f, indent=4)

        # Costruisci blocco output
        lines = ["\n🧬 *Threat Family Engine*"]
        lines.append(f"- Famiglia comportamentale: `{family_id}`")

        members = [m for m in fam_db[family_id]["members"] if m != target]
        if not members:
            lines.append("- Nessun altro membro noto in questa famiglia (per ora).")
        else:
            lines.append("- Altri membri noti della stessa famiglia:")
            for m in members[:10]:
                lines.append(f"  • `{m}`")

        threat_family_engine_block = "\n".join(lines)

    except Exception as e:
        threat_family_engine_block = f"\n🧬 *Threat Family Engine*\nErrore: {e}"
    # ---------------------------------------------------------
    # 🚀 THREAT CAMPAIGN ENGINE
    # ---------------------------------------------------------
    threat_campaign_engine_block = ""
    try:
        import json
        import os
        import hashlib

        camp_db_path = "data/threat_campaigns.json"

        if not os.path.exists("data"):
            os.makedirs("data")

        if not os.path.isfile(camp_db_path):
            with open(camp_db_path, "w") as f:
                json.dump({}, f)

        with open(camp_db_path, "r") as f:
            camp_db = json.load(f)

        # Crea un ID campagna basato sulla famiglia comportamentale
        camp_id_raw = family_id
        camp_id = hashlib.sha1(camp_id_raw.encode()).hexdigest()[:10].upper()

        # Se la campagna non esiste, creala
        if camp_id not in camp_db:
            camp_db[camp_id] = {
                "family": family_id,
                "members": [],
                "fingerprints": [],
                "ips": [],
            }

        # Aggiorna campagna
        if target not in camp_db[camp_id]["ips"]:
            camp_db[camp_id]["ips"].append(target)

        if fp_hash not in camp_db[camp_id]["fingerprints"]:
            camp_db[camp_id]["fingerprints"].append(fp_hash)

        if family_id not in camp_db[camp_id]["members"]:
            camp_db[camp_id]["members"].append(family_id)

        # Salva DB
        with open(camp_db_path, "w") as f:
            json.dump(camp_db, f, indent=4)

        # Costruisci output
        lines = ["\n🚀 *Threat Campaign Engine*"]
        lines.append(f"- Campagna identificata: `{camp_id}`")
        lines.append(f"- Famiglia principale: `{family_id}`")

        other_ips = [ip for ip in camp_db[camp_id]["ips"] if ip != target]
        if other_ips:
            lines.append("- Altri IP coinvolti nella stessa campagna:")
            for ip in other_ips[:10]:
                lines.append(f"  • `{ip}`")
        else:
            lines.append("- Nessun altro IP noto nella campagna (per ora).")

        threat_campaign_engine_block = "\n".join(lines)

    except Exception as e:
        threat_campaign_engine_block = f"\n🚀 *Threat Campaign Engine*\nErrore: {e}"
    # ---------------------------------------------------------
    # 📝 THREAT CAMPAIGN NARRATIVE
    # ---------------------------------------------------------
    threat_campaign_narrative_block = ""
    try:
        lines = ["\n📝 *Threat Campaign Narrative*"]

        lines.append(
            f"La campagna `{camp_id}` mostra un comportamento coerente con operazioni automatizzate "
            "basate su infrastrutture distribuite. La famiglia comportamentale principale "
            f"(`{family_id}`) evidenzia pattern ricorrenti che suggeriscono un'attività coordinata."
        )

        if len(camp_db[camp_id]["ips"]) > 1:
            lines.append(
                f"Sono stati identificati {len(camp_db[camp_id]['ips'])} IP coinvolti nella stessa campagna, "
                "indicando un cluster operativo distribuito."
            )
        else:
            lines.append(
                "Al momento è stato identificato un solo IP nella campagna, ma il pattern osservato "
                "suggerisce la possibilità di ulteriori membri."
            )

        if "DNS-DYN" in family_id:
            lines.append(
                "L'uso di DNS dinamico è coerente con botnet moderne e infrastrutture C2 flessibili."
            )

        if "JA3-STABLE" in family_id:
            lines.append(
                "La stabilità del profilo JA3 suggerisce l'impiego di un modulo di comunicazione costante."
            )

        if "CLUSTERED" in family_id:
            lines.append(
                "La presenza di correlazioni multi-IP rafforza l'ipotesi di un'infrastruttura coordinata."
            )

        threat_campaign_narrative_block = "\n".join(lines)

    except Exception as e:
        threat_campaign_narrative_block = f"\n📝 *Threat Campaign Narrative*\nErrore: {e}"
    # ---------------------------------------------------------
    # 📊 CAMPAIGN INTELLIGENCE SUMMARY
    # ---------------------------------------------------------
    campaign_intel_summary_block = ""
    try:
        lines = ["\n📊 *Campaign Intelligence Summary*"]

        ips = camp_db[camp_id]["ips"]
        fps = camp_db[camp_id]["fingerprints"]
        fams = camp_db[camp_id]["members"]

        lines.append(f"- IP coinvolti: `{len(ips)}`")
        lines.append(f"- Famiglie comportamentali: `{len(fams)}`")
        lines.append(f"- Fingerprint unici: `{len(fps)}`")

        # Rischio aggregato (semplice euristica)
        if threat_score_internal >= 7:
            agg_risk = "🚨 HIGH"
        elif threat_score_internal >= 4:
            agg_risk = "⚠️ MEDIUM"
        else:
            agg_risk = "🟢 LOW"

        lines.append(f"- Rischio aggregato campagna: {agg_risk}")

        # Pattern ricorrenti
        recurring = []
        if "DNS-DYN" in family_id:
            recurring.append("DNS dinamico")
        if "JA3-STABLE" in family_id:
            recurring.append("JA3 stabile")
        if "HIGH-SUSP" in family_id:
            recurring.append("Alta densità sospetti")
        if "CLUSTERED" in family_id:
            recurring.append("Correlazioni multi-IP")

        if recurring:
            lines.append(f"- Pattern ricorrenti: {', '.join(recurring)}")

        campaign_intel_summary_block = "\n".join(lines)

    except Exception as e:
        campaign_intel_summary_block = f"\n📊 *Campaign Intelligence Summary*\nErrore: {e}"

    # ---------------------------------------------------------
    # 🗺️ CAMPAIGN HEATMAP
    # ---------------------------------------------------------
    campaign_heatmap_block = ""
    try:
        proto_count = {}

        # Aggrega protocolli da tutti gli IP della campagna
        for ip in camp_db[camp_id]["ips"]:
            # Per ora usiamo la heatmap del primo IP come sorgente
            for line in threat_heatmap_block.splitlines():
                if "█" not in line:
                    continue

                # Estrai protocollo
                proto = line.split()[0].strip()

                # Escludi righe non valide
                if proto in ["-", "", "—", "━"]:
                    continue

                # Estrai conteggio
                try:
                    count = int(line.split("(")[-1].replace(")", ""))
                except:
                    continue

                proto_count[proto] = proto_count.get(proto, 0) + count

        # Costruzione heatmap aggregata
        lines = ["\n🗺️ *Campaign Heatmap*"]

        if not proto_count:
            lines.append("Nessun dato disponibile per la campagna.")
        else:
            max_val = max(proto_count.values())
            for proto, count in proto_count.items():
                bar = "█" * int((count / max_val) * 40)
                lines.append(f"- {proto:<8} {bar} ({count})")

        campaign_heatmap_block = "\n".join(lines)

    except Exception as e:
        campaign_heatmap_block = f"\n🗺️ *Campaign Heatmap*\nErrore: {e}"

    # ---------------------------------------------------------
    # 🌐 CAMPAIGN GRAPH ENGINE
    # ---------------------------------------------------------
    campaign_graph_block = ""
    try:
        lines = ["\n🌐 *Campaign Graph*"]

        lines.append(f"Campagna `{camp_id}`")
        lines.append(f"  ├── Famiglia: {family_id}")

        ips = camp_db[camp_id]["ips"]

        if not ips:
            lines.append("  │     └── Nessun IP registrato")
        else:
            for i, ip in enumerate(ips):
                prefix = "  │     ├──" if i < len(ips) - 1 else "  │     └──"
                lines.append(f"{prefix} IP: {ip}")

        campaign_graph_block = "\n".join(lines)

    except Exception as e:
        campaign_graph_block = f"\n🌐 *Campaign Graph*\nErrore: {e}"
    # ---------------------------------------------------------
    # 🔥 CAMPAIGN RISK ENGINE
    # ---------------------------------------------------------
    campaign_risk_block = ""
    try:
        lines = ["\n🔥 *Campaign Risk Engine*"]

        ips = camp_db[camp_id]["ips"]
        fams = camp_db[camp_id]["members"]
        fps = camp_db[camp_id]["fingerprints"]

        # Punteggio base
        score = 0

        # Numero IP
        if len(ips) >= 5:
            score += 3
        elif len(ips) >= 2:
            score += 2
        else:
            score += 1

        # Numero famiglie
        if len(fams) >= 3:
            score += 3
        elif len(fams) == 2:
            score += 2
        else:
            score += 1

        # Fingerprint unici
        if len(fps) >= 4:
            score += 3
        elif len(fps) >= 2:
            score += 2
        else:
            score += 1

        # Pattern comportamentali
        if "HIGH-SUSP" in family_id:
            score += 2
        if "CLUSTERED" in family_id:
            score += 2
        if "DNS-DYN" in family_id:
            score += 1

        # Badge finale
        if score >= 9:
            badge = "🚨 HIGH"
        elif score >= 5:
            badge = "⚠️ MEDIUM"
        else:
            badge = "🟢 LOW"

        lines.append(f"- Rischio aggregato campagna: {badge}")
        lines.append(f"- Score interno: `{score}`")

        campaign_risk_block = "\n".join(lines)

    except Exception as e:
        campaign_risk_block = f"\n🔥 *Campaign Risk Engine*\nErrore: {e}"

    # ---------------------------------------------------------
    # 🔥 ENTERPRISE RISK ENGINE
    # ---------------------------------------------------------
    risk_enterprise_block = ""
    try:
        risk_lines = ["\n🔥 *Enterprise Risk Assessment*"]

        score = 0

        # Volume
        if total > 2000: score += 2
        elif total > 500: score += 1

        # Alerts
        if alerts > 500: score += 2
        elif alerts > 100: score += 1

        # Suspicious ratio
        if suspicious_ratio > 0.20: score += 2
        elif suspicious_ratio > 0.10: score += 1

        # ASN
        if asn:
            infra = asn.get("infrastructure", "UNKNOWN")
            if infra == "HOSTING": score += 2
            if infra == "CLOUD": score += 1

        # Final label
        if score >= 6:
            label = "🚨 *High Risk*"
        elif score >= 3:
            label = "⚠️ *Medium Risk*"
        else:
            label = "🟢 *Low Risk*"

        risk_lines.append(f"- Valutazione complessiva: {label}")
        risk_lines.append(f"- Score interno: `{score}`")

        risk_enterprise_block = "\n".join(risk_lines)

    except Exception:
        risk_enterprise_block = ""
    # ---------------------------------------------------------
    # 🔗 CORRELAZIONI MULTI‑IP
    # ---------------------------------------------------------
    correlation_block = ""
    try:
        related = correlate_ip(target)
        if related:
            lines = ["\n🔗 *Correlazioni Multi‑IP*"]
            for r in related[:10]:
                ip = r.get("ip", "N/A")
                reason = r.get("reason", "correlazione rilevata")
                lines.append(f"- `{ip}` → {reason}")
            correlation_block = "\n".join(lines)
    except Exception:
        correlation_block = ""
    # ---------------------------------------------------------
    # ⚡ ANOMALY INDICATORS (DGA, JA3, DNS, Spikes)
    # ---------------------------------------------------------
    anomaly_block = ""
    try:
        lines = ["\n⚡ *Anomaly Indicators*"]

        # DGA detection (signature-based)
        dga_hits = [e for e in filtered if "DGA" in str(e.get("signature","")).upper()]
        if dga_hits:
            lines.append(f"- Possibile DGA rilevato → `{len(dga_hits)}` eventi")

        # JA3 anomalies
        ja3_values = [e.get("ja3") for e in filtered if e.get("ja3")]
        if ja3_values:
            uniq = len(set(ja3_values))
            if uniq > 10:
                lines.append(f"- Alta variabilità JA3 → `{uniq}` fingerprint diversi")

        # DNS pattern anomalies
        dns_events = [e for e in filtered if e.get("app_proto") == "dns"]
        if dns_events:
            long_queries = [e for e in dns_events if len(str(e.get("dns_query",""))) > 50]
            if long_queries:
                lines.append(f"- Query DNS molto lunghe → `{len(long_queries)}` eventi")

        # Volume spikes
        if total > 0:
            first = filtered[0].get("timestamp","")
            last = filtered[-1].get("timestamp","")
            lines.append(f"- Finestra temporale: `{first}` → `{last}`")

        anomaly_block = "\n".join(lines)

    except Exception:
        anomaly_block = ""

    # ---------------------------------------------------------
    # RESTO DEL SUMMARY
    # ---------------------------------------------------------
    executive = _build_executive_summary(target, filtered)
    analytics = _build_top_analytics(filtered)
    mini = _build_mini_timeline(filtered)
    mitre = _build_mitre(filtered)
    ioc = _build_ioc_section(target)

    # Separatore grafico SOC-grade
    separator = "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    msg = [
        separator,
        header,
        separator,

        asn_block,
        "",

        osint_block,
        "",

        osint_narrative_block,
        "",

        threat_block,
        "",

        threat_badge_block,
        "",

        threat_narrative_block,
        "",

        threat_behavior_block,
        "",

        threat_cluster_block,
        "",

        threat_score_block,
        "",

        killchain_block,
        "",

        threat_attribution_block,
        "",

        threat_summary_block,
        "",

        threat_heatmap_block,
        "",

        threat_timeline_block,
        "",

        threat_fingerprint_block,
        "",

        threat_confidence_badge_block,
        "",

        threat_storyline_block,
        "",

        analyst_commentary_block,
        "",

        threat_context_block,
        "",

        threat_pattern_matching_block,
        "",

        threat_family_engine_block,
        "",

        threat_campaign_engine_block,
        "",

        threat_campaign_narrative_block,
        "",

        campaign_intel_summary_block,
        "",

        campaign_heatmap_block,
        "",

        campaign_graph_block,
        "",

        campaign_risk_block,
        "",

        risk_enterprise_block,
        "",

        correlation_block,
        "",

        anomaly_block,
        "",

        executive,
        "",

        analytics,
        "",

        mini,
        "",

        mitre,
        "",

        ioc,
        "",
    ]

    # ---------------------------------------------------------
    # RISK BADGE FINALE
    # ---------------------------------------------------------
    final_risk = ""

    if "High Risk" in risk_enterprise_block:
        final_risk = "🚨 **HIGH RISK**"
    elif "Medium Risk" in risk_enterprise_block:
        final_risk = "⚠️ **MEDIUM RISK**"
    else:
        final_risk = "🟢 **LOW RISK**"

    msg.append(separator)
    msg.append(f"🏁 *RISK BADGE:* {final_risk}")
    msg.append(separator)

    return "\n".join(msg)
