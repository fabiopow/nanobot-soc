from modules.intelligence_alert_es import load_all_events

def build_campaign_heatmap(events=None):
    """
    Heatmap delle campagne basata sulle signature:
    - Raggruppa per signature
    - Conta per ora del giorno
    - Produce una heatmap ASCII leggibile
    """

    # Se il dispatcher non passa eventi, li carichiamo noi
    if events is None:
        events = load_all_events(limit=5000)

    heat = {}

    for ev in events:
        # Suricata usa alert.signature
        sig = ev.get("signature") or ev.get("alert", {}).get("signature")
        if not sig:
            continue

        # Timestamp corretto
        ts = ev.get("@timestamp") or ev.get("timestamp")
        if not ts or len(ts) < 13:
            continue

        hour = int(ts[11:13])

        if sig not in heat:
            heat[sig] = [0] * 24

        heat[sig][hour] += 1

    # Nessuna signature → nessuna campagna
    if not heat:
        return "🗺️ *Campaign Heatmap*\nNessuna campagna o signature rilevata negli eventi."

    lines = ["🗺️ *Campaign Heatmap (Signature → Ora)*\n"]

    for sig, hours in sorted(heat.items(), key=lambda x: sum(x[1]), reverse=True)[:10]:
        total = sum(hours)
        bar = ""

        max_val = max(hours) if max(hours) > 0 else 1

        for h in hours:
            level = int((h / max_val) * 10)
            bar += "█" * level if level > 0 else "░"

        lines.append(f"*{sig}*  `{total}`\n{bar}\n")

    return "\n".join(lines)
