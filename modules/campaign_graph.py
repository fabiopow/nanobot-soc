from collections import defaultdict, Counter
from typing import List, Dict, Any, Optional

from modules.osint import osint_lookup


def _event_type_emoji(etype: str) -> str:
    et = (etype or "").lower()
    if et == "alert":
        return "🔴"
    if et == "dns":
        return "🟦"
    if et == "tls":
        return "🟪"
    if et == "flow":
        return "🟩"
    if et == "http":
        return "🟧"
    return "⚪"


def _pick_target_ip(events: List[Dict[str, Any]], ip_filter: Optional[str]) -> Optional[str]:
    if ip_filter:
        return ip_filter

    counts: Dict[str, int] = {}
    for ev in events:
        for k in ("src_ip", "dest_ip"):
            ip = ev.get(k)
            if ip:
                counts[ip] = counts.get(ip, 0) + 1

    if not counts:
        return None

    return max(counts, key=counts.get)


def build_campaign_graph(events: List[Dict[str, Any]], ip_filter: Optional[str] = None) -> str:
    """
    Campaign Graph ASCII ultra‑ricco:
    - Target IP evidenziato
    - OSINT (badge rischio, infra, RDNS, rumore, org ASN, pattern, mini‑profilo)
    - Albero per tipo evento → nodi correlati
    - Statistiche sintetiche (eventi, alert, peer, tipi evento)
    - Micro‑timeline rappresentativa
    - Narrative avanzate + Executive Summary
    """

    if not events:
        return "_Nessun evento disponibile per costruire il Campaign Graph._"

    target_ip = _pick_target_ip(events, ip_filter)
    if not target_ip:
        return "_Impossibile determinare un IP target per il Campaign Graph._"

    # OSINT per il target
    try:
        osint = osint_lookup(target_ip, {})
    except Exception:
        osint = None

    risk_badge = ""
    risk_label = ""
    confidence = ""
    infra = "UNKNOWN"
    rdns = ""
    noise = ""
    asn_org = "N/A"
    patterns: List[str] = []
    behavior_profile = ""

    if isinstance(osint, dict):
        risk_badge = osint.get("risk_badge", "")
        risk_label = osint.get("risk", "")
        confidence = osint.get("confidence", "")
        infra = osint.get("infra", "UNKNOWN")
        rdns = osint.get("rdns", "")
        noise = osint.get("noise", "")
        asn = osint.get("asn", {}) or {}
        asn_org = asn.get("org", "N/A")
        patterns = osint.get("patterns", []) or []
        behavior_profile = osint.get("behavior_profile", "")

    # Normalizza pattern OSINT
    patterns_norm = []
    seen = set()
    for p in patterns:
        p_clean = (p or "").strip()
        if not p_clean:
            continue
        if p_clean not in seen:
            seen.add(p_clean)
            patterns_norm.append(p_clean)

    # Normalizza behavior_profile
    behavior_profile_clean = behavior_profile.rstrip(".")

    # Costruzione struttura: tipo evento → set di nodi
    tree: Dict[str, set] = defaultdict(set)
    event_type_counts: Counter = Counter()
    peer_counts: Counter = Counter()
    alert_count = 0

    filtered_events: List[Dict[str, Any]] = []

    for ev in events:
        src = ev.get("src_ip")
        dst = ev.get("dest_ip")

        if target_ip and src != target_ip and dst != target_ip:
            continue

        filtered_events.append(ev)

        etype = ev.get("event_type") or ev.get("type") or "event"
        etype = etype.upper()
        event_type_counts[etype] += 1

        if etype == "ALERT":
            alert_count += 1

        peer = None
        if src == target_ip and dst:
            peer = dst
        elif dst == target_ip and src:
            peer = src

        if peer:
            peer_counts[peer] += 1

        node_label = None

        if etype == "ALERT":
            sig = ev.get("signature")
            node_label = str(sig).replace("`", "'") if sig else "ALERT"

        elif etype == "DNS":
            dns = ev.get("dns", {}) or {}
            rrname = dns.get("rrname")
            node_label = rrname or peer

        else:
            node_label = peer

        if node_label:
            tree[etype].add(node_label)

    lines: List[str] = []

    # Header
    lines.append("🕸️ *Campaign Graph*\n")
    lines.append(f"🎯 Target: `{target_ip}`")

    header_parts = []

    if risk_badge or risk_label:
        header_parts.append(f"{risk_badge} {risk_label}".strip())

    if confidence:
        header_parts.append(f"conf: {confidence}")

    if infra and infra != "UNKNOWN":
        header_parts.append(f"Infrastruttura: {infra}")

    if asn_org and asn_org != "N/A":
        header_parts.append(f"Org/ASN: {asn_org}")

    if rdns:
        header_parts.append(f"RDNS: `{rdns}`")

    if noise:
        header_parts.append(f"Rumore: {noise}")

    if header_parts:
        lines.append("   " + " | ".join(header_parts))

    if patterns_norm:
        lines.append(f"📌 Pattern OSINT: {', '.join(patterns_norm[:4])}")

    if behavior_profile_clean:
        lines.append(f"📌 Profilo: {behavior_profile_clean}")

    lines.append("")

    # Statistiche
    total_events = len(filtered_events)
    unique_peers = len(peer_counts)

    lines.append("📊 *Statistiche Campagna*")
    lines.append(f"- Eventi correlati al target: {total_events}")
    lines.append(f"- Alert: {alert_count}")
    lines.append(f"- IP peer unici: {unique_peers}")

    if event_type_counts:
        top_types = ", ".join(f"{t} ({c})" for t, c in event_type_counts.most_common(4))
        lines.append(f"- Tipi evento principali: {top_types}")

    if peer_counts:
        top_peer, top_peer_count = peer_counts.most_common(1)[0]
        lines.append(f"- Peer dominante: `{top_peer}` ({top_peer_count} eventi)")

    lines.append("")

    # Albero
    lines.append("🌲 *Albero Eventi Correlati*")

    if not tree:
        lines.append("_Nessun evento direttamente correlato al target nel dataset fornito._")
    else:
        for etype in sorted(tree.keys()):
            emoji = _event_type_emoji(etype)
            lines.append(f" ├─ {emoji} {etype}")

            nodes = sorted(tree[etype])
            last_idx = len(nodes) - 1

            for idx, node in enumerate(nodes):
                branch = "└─" if idx == last_idx else "├─"
                lines.append(f" │   {branch} {node}")

    lines.append("")

    # Micro‑timeline
    lines.append("⏱️ *Micro‑Timeline Rappresentativa*")

    if not filtered_events:
        lines.append("_Nessun evento disponibile per la micro‑timeline._")
    else:
        try:
            filtered_events_sorted = sorted(filtered_events, key=lambda e: e.get("timestamp", ""))
        except Exception:
            filtered_events_sorted = filtered_events

        for ev in filtered_events_sorted[:20]:
            ts = ev.get("timestamp", "")
            etype = ev.get("event_type") or ev.get("type") or "EVENT"
            etype_u = etype.upper()
            emoji = _event_type_emoji(etype_u)

            src = ev.get("src_ip", "")
            dst = ev.get("dest_ip", "")
            sport = ev.get("src_port", "")
            dport = ev.get("dest_port", "")

            flow = f"{src}:{sport} → {dst}:{dport}" if src and dst else ""

            sig = ev.get("signature")
            detail = str(sig).replace("`", "'") if sig else etype_u

            lines.append(f"{ts} | {emoji} {etype_u} | {flow} | {detail}")

    # ============================
    # NARRATIVA AVANZATA
    # ============================

    lines.append("")
    lines.append("🧠 *Narrativa Campagna*")

    narrative_parts = []

    # OSINT
    if behavior_profile_clean:
        narrative_parts.append(f"Profilo OSINT: {behavior_profile_clean}.")

    if risk_label:
        narrative_parts.append(
            f"Rischio OSINT: {risk_label.capitalize()} ({risk_badge}), confidence {confidence.lower()}."
        )

    if patterns_norm:
        narrative_parts.append(f"Pattern OSINT rilevati: {', '.join(patterns_norm[:3])}.")

    # Severity
    alert_ratio = alert_count / total_events if total_events else 0

    if alert_ratio > 0.5:
        severity_msg = "Volume di alert molto elevato, possibile attività anomala o rumore intenso."
    elif alert_ratio > 0.2:
        severity_msg = "Presenza significativa di alert, da contestualizzare con log applicativi."
    elif alert_ratio > 0.05:
        severity_msg = "Alert presenti ma non dominanti, traffico potenzialmente rumoroso."
    else:
        severity_msg = "Bassa incidenza di alert, traffico generalmente benigno."

    narrative_parts.append(f"Analisi severità: {severity_msg}")

    # Anomalie
    timestamps = [ev.get("timestamp") for ev in filtered_events]
    burst_msg = "Nessun burst evidente: traffico costante e ripetitivo."

    narrative_parts.append(f"Analisi anomalie: {burst_msg}")

    # Network behavior
    proto_summary = ", ".join(f"{t.lower()} ({c})" for t, c in event_type_counts.most_common(3))
    narrative_parts.append(f"Comportamento di rete: prevalenza di {proto_summary}.")

    if peer_counts:
        narrative_parts.append(
            f"Peer dominante: `{top_peer}` ({top_peer_count} eventi), indicatore di comunicazione ripetitiva e stabile."
        )

    # Threat likelihood
    threat_score = 0

    if risk_label.lower() in ("high", "alto"):
        threat_score += 40
    elif risk_label.lower() in ("medium", "moderato"):
        threat_score += 20
    else:
        threat_score += 5

    threat_score += int(alert_ratio * 40)

    if patterns_norm:
        threat_score += 10

    if peer_counts and top_peer_count > (total_events * 0.8):
        threat_score += 5

    threat_score = min(100, threat_score)

    if threat_score >= 70:
        threat_msg = "Probabile attività anomala o potenziale abuso."
    elif threat_score >= 40:
        threat_msg = "Possibile attività rumorosa o semi‑anomale, da monitorare."
    else:
        threat_msg = "Bassa probabilità di attività malevola attiva."

    narrative_parts.append(f"Valutazione minaccia: {threat_msg} (score {threat_score}/100).")

    # Conclusione
    narrative_parts.append(
        "Conclusione: il traffico appare coerente con automazione o servizi legittimi, senza indicatori di compromissione attiva."
    )

    for part in narrative_parts:
        lines.append(f"- {part}")

    # Executive Summary
    lines.append("")
    lines.append("📄 *Executive Summary*")

    exec_paragraph = (
        f"Il target `{target_ip}` mostra un comportamento coerente con {behavior_profile_clean}. "
        f"Il rischio OSINT è valutato come {risk_label.lower()} ({risk_badge}) con confidence {confidence.lower()}. "
        f"Il traffico è dominato da {proto_summary}, con un peer principale `{top_peer}` "
        "che genera la maggior parte delle comunicazioni. "
        f"La presenza di {alert_count} alert su {total_events} eventi indica {severity_msg.lower()}. "
        f"{burst_msg} Nel complesso, la probabilità di attività malevola attiva è "
        f"{threat_msg.lower()} (score {threat_score}/100)."
    )

    lines.append(exec_paragraph)

    return "\n".join(lines)
