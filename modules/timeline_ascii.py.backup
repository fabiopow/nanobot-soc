from typing import List, Dict, Any
from modules.osint import osint_lookup


def _etype_emoji(etype: str) -> str:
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


def build_timeline_ascii(events: List[Dict[str, Any]], limit: int = 50) -> str:
    """
    Timeline ASCII avanzata:
    - timestamp
    - tipo evento (alert, flow, tls, dns, http…)
    - src_ip:src_port → dest_ip:dest_port
    - signature o info rilevanti
    - OSINT (solo per l’IP target)
    - sintesi finale + mini‑narrativa
    """

    lines: List[str] = ["🕒 *Timeline ASCII Avanzata*\n"]

    if not events:
        return "🕒 *Timeline ASCII Avanzata*\n\n_Nessun evento disponibile._"

    # Determina l’IP target (quello più ricorrente negli eventi)
    ip_counts: Dict[str, int] = {}
    for ev in events:
        for k in ("src_ip", "dest_ip"):
            ip = ev.get(k)
            if ip:
                ip_counts[ip] = ip_counts.get(ip, 0) + 1

    target_ip = max(ip_counts, key=ip_counts.get) if ip_counts else None

    # Lookup OSINT SOLO per l’IP target
    osint = None
    if target_ip:
        try:
            osint = osint_lookup(target_ip, {})
        except Exception:
            osint = None

    risk_badge = ""
    risk_label = ""
    confidence = ""
    patterns: List[str] = []

    if isinstance(osint, dict):
        risk_badge = osint.get("risk_badge", "")
        risk_label = osint.get("risk", "")
        confidence = osint.get("confidence", "")
        patterns = osint.get("patterns", []) or []

    shown_events = events[:limit]
    total_shown = len(shown_events)
    alert_count = 0

    first = True

    for ev in shown_events:
        ts = ev.get("timestamp", "")

        etype = ev.get("event_type", "").upper()
        if not etype:
            etype = ev.get("type", "EVENT").upper()

        emoji = _etype_emoji(etype)

        if etype == "ALERT":
            alert_count += 1

        src = ev.get("src_ip", "")
        dst = ev.get("dest_ip", "")
        sport = ev.get("src_port", "")
        dport = ev.get("dest_port", "")

        flow = f"{src}:{sport} → {dst}:{dport}" if src and dst else ""

        # Evidenzia il target
        if target_ip and (src == target_ip or dst == target_ip):
            flow = f"{flow}  [🎯 target]"

        sig = ev.get("signature")
        if sig:
            sig = str(sig).replace("`", "'")
        else:
            sig = ""

        # JA3
        ja3 = ""
        flow_data = ev.get("flow", {})
        if isinstance(flow_data, dict):
            ja3 = flow_data.get("ja3")

        # app_proto
        app = ev.get("app_proto")

        # Dettaglio evento
        detail = sig or ja3 or app or ""

        # Separatore tra eventi (tranne il primo)
        if not first:
            lines.append("────────────────────────────────────────")
        first = False

        # Riga principale
        if detail:
            lines.append(f"{ts} | {emoji} {etype} | {flow} | {detail}")
        else:
            lines.append(f"{ts} | {emoji} {etype} | {flow}")

        # Riga OSINT (solo per l’IP target)
        if osint and (src == target_ip or dst == target_ip):
            osint_line_parts = []
            if risk_badge or risk_label:
                osint_line_parts.append(f"{risk_badge} {risk_label}".strip())
            if confidence:
                osint_line_parts.append(f"conf: {confidence}")
            if osint_line_parts:
                lines.append("   " + " — ".join(osint_line_parts))

    # Sintesi finale
    lines.append("\n📊 *Sintesi Timeline*")
    lines.append(f"- Eventi mostrati: {total_shown}")
    lines.append(f"- Alert: {alert_count}")

    if risk_badge or risk_label:
        lines.append(f"- Rischio OSINT: {risk_badge} {risk_label} (conf: {confidence or 'N/D'})")

    if patterns:
        uniq_patterns = []
        seen_p = set()
        for p in patterns:
            p_clean = (p or "").strip()
            if not p_clean:
                continue
            if p_clean not in seen_p:
                seen_p.add(p_clean)
                uniq_patterns.append(p_clean)
        if uniq_patterns:
            lines.append(f"- Pattern OSINT: {', '.join(uniq_patterns[:4])}")

    # Mini‑narrativa finale
    if risk_label:
        lines.append("")
        lines.append(
            "🧠 *Narrativa*: "
            "il comportamento osservato è coerente con il profilo OSINT indicato; "
            "contestualizzare sempre gli eventi con log applicativi e pattern temporali."
        )

    return "\n".join(lines)
