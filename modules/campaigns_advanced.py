# modules/campaigns_advanced.py
# Executive-grade report per /campaigns-adv (multi-messaggio, 6+ blocchi)
# Basato su detect_campaigns_v2()

# ---------------------------------------------------------
# STUB LEGACY (compatibilità con auto_response.py)
# ---------------------------------------------------------
def detect_advanced_campaigns(*args, **kwargs):
    return []


# ---------------------------------------------------------
# UTILITY
# ---------------------------------------------------------
def _fmt_risk_bar(score):
    try:
        s = int(score)
    except Exception:
        return "N/D"
    s = max(0, min(s, 100))
    blocks = s // 10
    return "█" * blocks + "░" * (10 - blocks)


def _safe_list(val):
    return val if isinstance(val, list) else []


def _fmt_percent(val, total):
    if not total:
        return "0%"
    try:
        return f"{(val / total) * 100:.1f}%"
    except Exception:
        return "0%"


def _ascii_bar(value, max_value, width=20):
    if max_value <= 0:
        return ""
    filled = int((value / max_value) * width)
    return "█" * filled + "░" * (width - filled)


# ---------------------------------------------------------
# BLOCCO EXECUTIVE REPORT
# ---------------------------------------------------------
def build_campaigns_adv_blocks(engine_result: dict) -> list[str]:
    blocks: list[str] = []

    summary = engine_result.get("summary", {})
    risk_overview = engine_result.get("risk_overview", {})
    narrative = engine_result.get("narrative", {})
    # -------------------------------------------------
    # BLOCCO 0 — Executive Narrative (nuovo, opzionale)
    # -------------------------------------------------
    exec_narr = narrative.get("executive", {})

    if exec_narr:
        b0 = "🧠 *Executive Narrative*\n"
        b0 += f"- *Threat Level:* {exec_narr.get('threat_level', 'N/D')}\n"
        b0 += f"- *Confidence Score:* {exec_narr.get('confidence_score', 'N/D')}\n"
        b0 += f"- *Context:* {exec_narr.get('context', 'N/D')}\n\n"

        recs = exec_narr.get("recommended_actions", [])
        if recs:
            b0 += "🛠️ *Raccomandazioni Operative (Motore v2)*\n"
            for r in recs:
                b0 += f"- {r}\n"

        blocks.append(b0)

    global_risk = risk_overview.get("global_risk", summary.get("global_risk", 0))
    risk_bar = _fmt_risk_bar(global_risk)

    clusters = _safe_list(engine_result.get("clusters"))
    behavioral = _safe_list(engine_result.get("behavioral"))
    mitre = _safe_list(engine_result.get("mitre"))
    multi_host = _safe_list(engine_result.get("multi_host_view"))
    anomaly_indicators = _safe_list(engine_result.get("anomaly_indicators"))
    signatures = _safe_list(engine_result.get("top_signatures"))
    categories = _safe_list(engine_result.get("top_categories"))
    trend = engine_result.get("trend_24h", {})

    # -------------------------------------------------
    # BLOCCO 1 — Executive Summary
    # -------------------------------------------------
    b1 = "📊 *Executive Campaign Report — Campaign Engine v2*\n\n"
    b1 += "📌 *Executive Summary*\n"
    b1 += (
        f"- Alert totali: *{summary.get('total_alerts', 'N/D')}*\n"
        f"- Cluster logici: *{summary.get('logical_clusters', 'N/D')}*\n"
        f"- Cluster comportamentali: *{summary.get('behavioral_clusters', 'N/D')}*\n"
        f"- Indicatori MITRE: *{summary.get('mitre_hits', 'N/D')}*\n"
        f"- Global Risk: *{global_risk} / 100*  `{risk_bar}`\n"
    )
    blocks.append(b1)

    # -------------------------------------------------
    # BLOCCO 2 — Indicatori di rischio
    # -------------------------------------------------
    b2 = "🧭 *Indicatori di Rischio*\n"
    if anomaly_indicators:
        for a in anomaly_indicators:
            b2 += f"- {a}\n"
    else:
        b2 += "- Nessun indicatore di anomalia critico rilevato.\n"

    if behavioral:
        b2 += f"\n⏱️ Cluster comportamentali rilevati: *{len(behavioral)}* (burst / beaconing).\n"
    if clusters:
        b2 += f"🧩 Cluster logici attivi: *{len(clusters)}*.\n"
    if mitre:
        b2 += f"🧠 Indicatori MITRE attivi: *{len(mitre)}*.\n"

    blocks.append(b2)

    # -------------------------------------------------
    # BLOCCO 3 — Priorità di intervento
    # -------------------------------------------------
    b3 = "🚨 *Priorità di Intervento*\n"
    priorities = []

    for h in multi_host:
        hr = h.get("risk", 0)
        if hr >= 60:
            priorities.append(
                f"- Host `{h.get('ip', 'N/D')}` — Risk *{hr}/100* "
                f"(alert: {h.get('alerts', 'N/D')})"
            )

    if mitre:
        priorities.append(
            f"- Presenza di tecniche MITRE ATT&CK attive: *{len(mitre)}* indicatori da verificare."
        )

    if not priorities:
        b3 += "- Nessuna priorità critica immediata. Monitoraggio continuo raccomandato.\n"
    else:
        b3 += "\n".join(priorities) + "\n"

    blocks.append(b3)

    # -------------------------------------------------
    # BLOCCO 4 — Cluster chiave
    # -------------------------------------------------
    b4 = "🧩 *Cluster Chiave*\n"
    if not clusters:
        b4 += "- Nessun cluster logico rilevato.\n"
    else:
        for c in clusters[:5]:
            b4 += (
                f"- `{c.get('key', 'N/D')}` ({c.get('type', 'N/D')})\n"
                f"  Host coinvolti: {', '.join(c.get('hosts', [])) or 'N/D'}\n"
                f"  Eventi: *{c.get('count', 'N/D')}* — Risk: *{c.get('risk', 'N/D')} / 100*\n\n"
            )
    blocks.append(b4)

    # -------------------------------------------------
    # BLOCCO 5 — MITRE Focus
    # -------------------------------------------------
    b5 = "🧠 *MITRE ATT&CK Focus*\n"
    if not mitre:
        b5 += "- Nessun indicatore MITRE attivo.\n"
    else:
        for t, desc, info in mitre[:5]:
            ip = info.get("ip", "N/D") if isinstance(info, dict) else "N/D"
            b5 += f"- `{t}` su `{ip}` — {desc}\n"
    blocks.append(b5)

    # -------------------------------------------------
    # BLOCCO 6 — Sintesi + Raccomandazioni
    # -------------------------------------------------
    b6 = "📑 *Sintesi per Management*\n"
    if narrative.get("global"):
        b6 += narrative["global"] + "\n\n"
    else:
        if global_risk >= 70:
            b6 += (
                "Il contesto attuale mostra una campagna ad alto rischio, "
                "con più cluster attivi e indicatori MITRE presenti.\n\n"
            )
        elif global_risk >= 40:
            b6 += (
                "Il contesto presenta attività anomale ma sotto controllo.\n\n"
            )
        else:
            b6 += (
                "Il profilo di rischio complessivo è moderato/basso.\n\n"
            )

    b6 += "🛠️ *Raccomandazioni Operative*\n"
    recs = []

    if global_risk >= 70:
        recs.append("- Isolare o segmentare gli host con rischio ≥ 70/100.")
        recs.append("- Analizzare i flussi DNS e TLS verso IP/host ad alta entropia.")
        recs.append("- Correlare MITRE con log endpoint/EDR.")
    elif global_risk >= 40:
        recs.append("- Abilitare alerting sugli host con rischio ≥ 50/100.")
        recs.append("- Verificare servizi esposti verso Internet.")
    else:
        recs.append("- Mantenere il monitoraggio attuale.")
        recs.append("- Validare periodicamente le baseline comportamentali.")

    for r in recs:
        b6 += f"{r}\n"

    blocks.append(b6)

    # -------------------------------------------------
    # BLOCCO 7 — Top Host a Rischio
    # -------------------------------------------------
    if multi_host:
        b7 = "🔥 *Top Host a Rischio*\n"
        sorted_hosts = sorted(multi_host, key=lambda x: x.get("risk", 0), reverse=True)
        # Filtra solo host con risk > 0
        filtered = [h for h in sorted_hosts if h.get("risk", 0) > 0]
        if not filtered:
            b7 = None
        else:
            for h in filtered[:5]:
                ip = h.get("ip", "N/D")
                risk = h.get("risk", 0)
                alerts = h.get("alerts", 0)
                b7 += f"- `{ip}` — Risk *{risk}/100* — {alerts} alert\n"
    else:
        b7 = None

    if b7:
        blocks.append(b7)

    # -------------------------------------------------
    # BLOCCO 8 — Top Signature
    # -------------------------------------------------
    if signatures:
        b8 = "🧬 *Top Signature*\n"
        for sig, count in signatures[:5]:
            b8 += f"- `{sig}` → {count} alert\n"
        blocks.append(b8)

    # -------------------------------------------------
    # BLOCCO 9 — Top Category
    # -------------------------------------------------
    if categories:
        b9 = "📚 *Top Category*\n"
        for cat, count in categories[:5]:
            b9 += f"- `{cat}` → {count} alert\n"
        blocks.append(b9)

    # -------------------------------------------------
    # BLOCCO 10 — Trend 24h
    # -------------------------------------------------
    if trend:
        b10 = "📈 *Trend 24h*\n"
        total = max(trend.values())
        for hour, val in trend.items():
            bar = _ascii_bar(val, total)
            b10 += f"{hour}: {bar} ({val})\n"
        blocks.append(b10)

    # -------------------------------------------------
    # BLOCCO 11 — Threat Landscape Overview
    # -------------------------------------------------
    b11 = "🌐 *Threat Landscape Overview*\n"
    b11 += f"- Cluster attivi: *{len(clusters)}*\n"
    b11 += f"- MITRE attivi: *{len(mitre)}*\n"
    b11 += f"- Host monitorati: *{len(multi_host)}*\n"
    b11 += f"- Signature attive: *{len(signatures)}*\n"
    b11 += f"- Categorie attive: *{len(categories)}*\n"
    blocks.append(b11)

    return blocks
