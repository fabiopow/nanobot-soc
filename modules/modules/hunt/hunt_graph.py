# modules/hunt/hunt_graph.py
from modules.hunt import hunt_core as core
from modules.hunt import hunt_summary

def _build_graph(pattern, ip):
    # Estrazione dati RAW dal motore di summary
    events, top_trace, shadows, quic_tun = hunt_summary._collect_raw(pattern)

    # Correlazione tramite il nuovo core
    correlated = core.correlate_entities(top_trace, shadows, quic_tun)

    # Entità principale (l'host interno specificato nel comando)
    main = next((c for c in correlated if c.get("ip") == ip), None)
    
    # Fallback robusto: se non trova l'IP esatto, usa il primo correlato o crea un nodo base
    if not main and correlated:
        main = correlated[0]
    elif not main:
        main = {"ip": ip, "super_score": 0.0, "class": "Unknown"}

    # Mappa endpoint per IP
    endpoints = {}

    # Analisi Tunnel (QUIC/TLS/DNS)
    for t_raw in quic_tun:
        t = core.normalize_quic_item(t_raw)
        src = t.get("src_ip")
        dst = t.get("dest_ip")

        if src != ip or not dst:
            continue

        ep = endpoints.setdefault(dst, {"ip": dst, "tunnels": []})
        ep["tunnels"].append({
            "protocol": t.get("proto", "UNKNOWN"),
            "events": t.get("events", 0),
            "score": t.get("score", 0.0),
        })

    # Arricchisci gli endpoint trovati
    for c in correlated:
        ep = endpoints.get(c.get("ip"))
        if not ep:
            continue
        ep["class"] = core.classify_label(c.get("class"))
        ep["super_score"] = c.get("super_score", 0.0)

    # Generazione Rappresentazione ASCII (Executive Style)
    lines = []
    lines.append("🕸️ **HUNTGRAPH — RELAZIONI DI RETE**")
    lines.append("────────────────────────────────────")
    lines.append(f"**Pivot:** `{ip}` ({core.classify_label(main.get('class'))})")
    lines.append(f"**Pattern:** `{pattern}` | **Super-Score:** `{main.get('super_score', 0.0):.1f}/100`")
    lines.append("")

    if not endpoints:
        lines.append("  └─ 🟢 Nessun endpoint o tunnel sospetto rilevato.")
        return "\n".join(lines), None

    eps_sorted = sorted(endpoints.values(), key=lambda e: e.get("super_score", 0.0), reverse=True)
    last_idx = len(eps_sorted) - 1

    for idx, ep in enumerate(eps_sorted):
        prefix = "└──" if idx == last_idx else "├──"
        ep_class = ep.get("class", "Unknown Endpoint")
        
        # Icona di stato basata sullo score dell'endpoint
        score = ep.get("super_score", 0.0)
        status_icon = "🔴" if score > 5 else "🟡" if score > 2 else "📍"
        
        lines.append(f"{prefix} {status_icon} **{ep['ip']}** ({ep_class})")

        tunnels = ep.get("tunnels", [])
        t_last = len(tunnels) - 1
        for j, t in enumerate(tunnels):
            sub_indent = "      " if idx == last_idx else "│     "
            sub_prefix = "└──" if j == t_last else "├──"

            proto = t.get("protocol", "UNKNOWN")
            ev = t.get("events", 0)
            t_score = t.get("score", 0.0)
            
            # Icona protocollo
            p_icon = "🛰️" if "QUIC" in proto else "🔒" if "TLS" in proto else "🔍"
            lines.append(f"{sub_indent}{sub_prefix} {p_icon} `{proto}` Tunnel (Ev: {ev} | Score: {t_score:.2f})")

    lines.append("────────────────────────────────────")
    return "\n".join(lines), None

def _split_message(msg, limit=3500):
    parts = []
    while len(msg) > limit:
        cut = msg.rfind("\n", 0, limit)
        if cut == -1: cut = limit
        parts.append(msg[:cut])
        msg = msg[cut:]
    parts.append(msg)
    return parts

def handle_huntgraph(parts, send_message):
    if len(parts) < 2:
        return send_message("🔍 **Uso:** `/huntgraph <IP> [pattern_opzionale]`")

    ip = parts[1].strip()
    # Se non viene fornito un pattern, usiamo l'IP stesso per cercare le correlazioni di quell'host
    pattern = parts[2].strip() if len(parts) > 2 else ip

    try:
        ascii_graph, _ = _build_graph(pattern, ip)

        if ascii_graph is None:
            return send_message(f"⚠️ Nessuna entità correlata trovata per {ip} con pattern `{pattern}`")

        chunks = _split_message(ascii_graph)
        for chunk in chunks:
            send_message(chunk)

    except Exception as e:
        send_message(f"❌ Errore durante la generazione del grafo: {str(e)}")

    return None
