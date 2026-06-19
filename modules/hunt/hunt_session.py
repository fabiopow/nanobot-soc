# modules/hunt/hunt_session.py
from modules.hunt import hunt_trace, hunt_deep, hunt_tunnel, hunt_summary

def _capture_output(func, parts):
    buffer = []

    def _collector(msg):
        buffer.append(msg)

    func(parts, _collector)
    return "\n".join(buffer).strip() if buffer else "Nessun risultato"

def _split_message(msg, limit=3500):
    parts = []
    while len(msg) > limit:
        cut = msg.rfind("\n", 0, limit)
        if cut == -1:
            cut = limit
        parts.append(msg[:cut])
        msg = msg[cut:]
    parts.append(msg)
    return parts

def handle_huntsession(parts, send_message):
    if len(parts) < 2:
        return send_message("Uso: /huntsession <pattern>")

    pattern = parts[1].strip()

    # Cattura output dei moduli
    trace_out = _capture_output(hunt_trace.handle_hunttrace, parts)
    deep_out = _capture_output(hunt_deep.handle_huntdeep, parts)
    tunnel_out = _capture_output(hunt_tunnel.handle_hunttunnel, parts)

    # Correlazione finale
    summary_out = _capture_output(
        lambda p, s: hunt_summary.handle_huntreport(
            ["/huntreport", pattern, "summary"], s
        ),
        parts
    )

    # Costruzione report ULTRA
    report = "🧵 HUNTSESSION — ULTRA EXECUTIVE\n"
    report += "────────────────────────────────────\n\n"
    report += f"Pattern analizzato: `{pattern}`\n\n"

    report += "1️⃣ *HUNTTRACE*\n"
    report += trace_out + "\n\n"

    report += "2️⃣ *HUNTDEEP*\n"
    report += deep_out + "\n\n"

    report += "3️⃣ *HUNTTUNNEL*\n"
    report += tunnel_out + "\n\n"

    report += "4️⃣ *CORRELAZIONE FINALE*\n"
    report += summary_out + "\n\n"

    # Split automatico
    parts = _split_message(report)
    for idx, p in enumerate(parts, start=1):
        send_message(f"[Parte {idx}/{len(parts)}]\n{p}")

    return None
