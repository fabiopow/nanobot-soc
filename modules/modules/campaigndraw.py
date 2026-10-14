# Campaign Graph ASCII avanzato

from modules.intelligence_alert_es import load_events_alert_es

def build_campaign_graph(ip, max_nodes=15):
    events = load_events_alert_es(limit=5000)

    filtered = [e for e in events if e.get("src_ip") == ip]

    if not filtered:
        return f"_Nessun evento trovato per `{ip}`._"

    counts = {}
    for e in filtered:
        dst = e.get("dest_ip") or "unknown"
        dport = e.get("dest_port") or "-"
        key = (dst, dport)
        counts[key] = counts.get(key, 0) + 1

    sorted_counts = sorted(counts.items(), key=lambda x: x[1], reverse=True)
    top = sorted_counts[:max_nodes]

    total_events = sum(c for _, c in sorted_counts)
    total_nodes = len(sorted_counts)

    lines = []
    lines.append(f"🕸️ *Campaign Graph per `{ip}`*\n")
    lines.append(f"Totale eventi: *{total_events}*  |  Nodi: *{total_nodes}*  |  Top mostrati: *{len(top)}*\n")

    if not top:
        lines.append("_Nessun nodo di destinazione rilevante._")
        return "\n".join(lines)

    max_count = max(c for _, c in top)
    scale = 40 / max_count if max_count > 0 else 1

    lines.append("Destinazione           Porta   Eventi   Grafico")
    lines.append("────────────────────────────────────────────────────────────")

    for (dst, dport), count in top:
        bar = "█" * max(1, int(count * scale))
        lines.append(f"{dst:21} {str(dport):>5}   {count:6}   {bar}")

    lines.append("\n📌 *Note:*")
    lines.append("- Ogni barra rappresenta il volume relativo di eventi verso una destinazione.")
    lines.append("- Usa /campaigns-adv o /campaignstory per analisi avanzata.")

    return "\n".join(lines)


def handle_campaigndraw(parts, send_message):
    if len(parts) < 2:
        return "Uso: /campaigndraw <ip>"

    ip = parts[1]
    graph = build_campaign_graph(ip)

    if len(graph) > 3500:
        chunks = [graph[i:i+3500] for i in range(0, len(graph), 3500)]
        for c in chunks:
            send_message(c)
        return None

    send_message(graph)
    return None
