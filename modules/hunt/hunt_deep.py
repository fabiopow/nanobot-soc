# modules/hunt/hunt_deep.py
from modules import threat_hunting as hunting
from modules.hunt import hunt_core as core

def build_shadow_map(events):
    shadow = {}
    src_dest_map = {}

    for e in events:
        src_ip = e.get("ip", "")
        if not src_ip:
            continue

        dsts = e.get("destinations", [])
        src_dest_map.setdefault(src_ip, set())
        for d in dsts:
            if not d:
                continue
            src_dest_map[src_ip].add(d)
            s = shadow.setdefault(d, {"count": 0, "sources": set(), "events": []})
            s["count"] += e.get("count", 0)
            s["sources"].add(src_ip)
            s["events"].append(e)

    return shadow, src_dest_map

def score_shadow_endpoint(ip, data, src_dest_map, osint_cache):
    o = core.enrich_osint(ip, osint_cache)
    provider = str(o.get("provider", "")).lower()
    risk_label = str(o.get("risk_label", "")).lower()

    total_events = data["count"]
    sources = data["sources"]
    n_sources = len(sources)

    exclusive_hosts = 0
    for s in sources:
        dests = src_dest_map.get(s, set())
        if len(dests) == 1:
            exclusive_hosts += 1
        elif len(dests) <= 3 and ip in dests:
            exclusive_hosts += 0.5

    score = 0
    score += min(total_events / 100, 25)

    if n_sources == 1:
        score += 20
    elif n_sources <= 3:
        score += 10

    score += min(exclusive_hosts * 10, 25)

    if "high" in risk_label:
        score += 20
    elif "medium" in risk_label:
        score += 10

    if any(h in provider for h in core.CLOUD_HINTS):
        score += 10

    score = max(0, min(score, 100))

    metrics = {
        "total_events": total_events,
        "n_sources": n_sources,
        "exclusive_hosts": exclusive_hosts,
    }

    return score, o, metrics

def identify_shadow_endpoints(events):
    shadow_map, src_dest_map = build_shadow_map(events)
    osint_cache = {}
    results = []

    for ip, data in shadow_map.items():
        score, o, metrics = score_shadow_endpoint(ip, data, src_dest_map, osint_cache)
        if score <= 0:
            continue
        results.append({
            "ip": ip,
            "score": score,
            "osint": o,
            "metrics": metrics,
            "data": data,
        })

    results.sort(key=lambda x: x["score"], reverse=True)
    return results

def build_shadow_executive_report(pattern, shadows):
    report = "🜂 HUNT DEEP — ULTRA EXECUTIVE\n"
    report += "────────────────────────────────────\n\n"
    report += f"Pattern analizzato: `{pattern}`\n"
    report += f"Endpoint sospetti identificati: {len(shadows)}\n\n"

    top = shadows[:5]

    for idx, s in enumerate(top, start=1):
        ip = s["ip"]
        score = s["score"]
        osint = s["osint"] or {}
        metrics = s["metrics"] or {}
        data = s["data"]

        country = osint.get("country", "N/A")
        asn = osint.get("asn", "N/A")
        provider = osint.get("provider", "N/A")
        risk = osint.get("risk_label", "Unknown")

        total_events = metrics.get("total_events", data.get("count", 0))
        n_sources = metrics.get("n_sources", len(data.get("sources", [])))
        exclusive_hosts = metrics.get("exclusive_hosts", 0)

        classification = core.classify_endpoint(ip, osint)
        class_label = core.classify_label(classification)
        risk_badge = core.risk_badge_from_score(score)

        temporal = core.temporal_pattern_from_events(data["events"], ip_key="destinations", filter_ip=ip)

        report += f"*{idx}. {class_label} — SHADOW C2 TRACE: {ip}*\n"
        report += f"Threat Score: {score:.1f}/100 ({risk_badge})\n"
        report += f"Provider: {country} ({asn} - {provider})\n"
        report += f"Reputazione OSINT: {risk}\n"
        report += f"Eventi totali verso questo endpoint: {total_events}\n"
        report += f"Host interni coinvolti: {n_sources} (host quasi esclusivi: {exclusive_hosts})\n"
        report += f"Pattern temporale: {temporal['desc']}\n"

        sources = sorted(list(data.get("sources", [])))
        if sources:
            preview = ", ".join(sources[:5])
            if len(sources) > 5:
                preview += f" (+{len(sources)-5} altri)"
            report += f"Host interni che parlano con questo endpoint: {preview}\n"

        report += "\n🏁 *Raccomandazione executive*\n"
        if classification in ("CLOUD_THREAT", "CLOUD_SHADOW"):
            report += (
                "• Endpoint cloud con comportamento anomalo: verificare se è legato a servizi legittimi.\n"
                "• Se non riconosciuto, considerare blocco temporaneo e analisi dei processi sugli host coinvolti.\n"
            )
        elif classification == "INTERNAL_SHADOW":
            report += (
                "• Host interno che funge da pivot verso questo endpoint: priorità alta per analisi locale.\n"
            )
        else:
            report += (
                "• Endpoint non chiaramente malevolo: monitorare e correlare con altri pattern (tunnel, DNS, QUIC).\n"
            )

        report += "\n"

    return report

def handle_huntdeep(parts, send_message):
    if len(parts) < 2:
        return "Uso: /huntdeep <pattern>"

    pattern = " ".join(parts[1:]).lower().strip()
    if not pattern:
        return "Uso: /huntdeep <pattern>"

    events = hunting.hunt(pattern)
    if not events:
        send_message(f"Nessun evento trovato per il pattern `{pattern}`")
        return None

    events = [e for e in events if isinstance(e, dict)]

    shadows = identify_shadow_endpoints(events)
    if not shadows:
        send_message("Nessun endpoint sospetto identificato nel pattern corrente.")
        return None

    report = build_shadow_executive_report(pattern, shadows)
    send_message(report)
    return None
