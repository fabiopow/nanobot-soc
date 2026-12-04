from modules.campaigns_advanced import detect_advanced_campaigns
from modules.campaign_graph import build_campaign_graph
from modules.campaign_heatmap import build_campaign_heatmap
from modules.campaign_story import build_campaign_story

def campaign_handler(parts, load_events):
    """
    Dispatcher per i comandi Campaign:
    - /campaign
    - /campaign <ip>
    - /campaign graph
    - /campaign graph <ip>
    - /campaign heatmap
    - /campaign heatmap <ip>
    - /story campaign
    - /story campaign <ip>
    - /storycampaign
    - /campaigncompare <ip1> <ip2>
    - /campaignmulticomp
    """

    if len(parts) < 1:
        return "Comando non valido."

    subcmd = parts[0].lower()
    subaction = parts[1].lower() if len(parts) > 1 else None
    ip_filter = None

    # Se il secondo parametro NON è un subcomando, allora è un IP
    if subaction not in ["graph", "heatmap", "campaign"]:
        ip_filter = subaction
        subaction = None

    # Carica eventi Suricata
    events = load_events()
    if not events:
        return "_Nessun evento disponibile._"

    # ---------------------------------------------------------
    # /campaign  (detection)
    # ---------------------------------------------------------
    if subcmd == "/campaign" and subaction is None:
        campaigns = detect_advanced_campaigns(events)

        if ip_filter:
            filtered = [
                e for e in events
                if e.get("src_ip") == ip_filter or e.get("dest_ip") == ip_filter
            ]
            campaigns = detect_advanced_campaigns(filtered)

        if not campaigns:
            return f"_Nessuna campagna rilevata per `{ip_filter}`._" if ip_filter else "_Nessuna campagna rilevata._"

        msg = ["🎯 *Campaign Detection*\n"]
        for c in campaigns[:10]:
            msg.append(f"*Signature:* `{c['signature']}`")
            msg.append(f"Eventi: `{c['count']}`")
            msg.append(f"IP coinvolti: `{len(c['ips'])}`")
            msg.append(f"Destinazioni: `{len(c['destinations'])}`\n")

        return "\n".join(msg)

    # ---------------------------------------------------------
    # /campaign graph
    # ---------------------------------------------------------
    if subcmd == "/campaign" and subaction == "graph":
        return build_campaign_graph(events, ip_filter)

    if subcmd == "/campaigngraph":
        return build_campaign_graph(events, ip_filter)

    # ---------------------------------------------------------
    # /campaign heatmap
    # ---------------------------------------------------------
    if subcmd == "/campaign" and subaction == "heatmap":
        filtered = events
        if ip_filter:
            filtered = [
                e for e in events
                if e.get("src_ip") == ip_filter or e.get("dest_ip") == ip_filter
            ]
        return build_campaign_heatmap(filtered)

    if subcmd == "/campaignheatmap":
        return build_campaign_heatmap(events)

    # ---------------------------------------------------------
    # /story campaign
    # ---------------------------------------------------------
    if subcmd == "/story" and subaction == "campaign":
        return build_campaign_story(events, ip_filter)

    if subcmd == "/storycampaign":
        return build_campaign_story(events, ip_filter)

    # ---------------------------------------------------------
    # /campaigncompare <ip1> <ip2>
    # ---------------------------------------------------------
    if subcmd == "/campaigncompare":
        if len(parts) != 3:
            return "Uso: /campaigncompare <IP1> <IP2>"

        ip1 = parts[1]
        ip2 = parts[2]

        from modules.campaign_compare import build_campaign_compare

        try:
            return build_campaign_compare(ip1, ip2)
        except Exception as e:
            return f"Errore Campaign Compare: {e}"

    # ---------------------------------------------------------
    # /campaignmulticomp  (auto-correlazione multi-host)
    # ---------------------------------------------------------
    if subcmd == "/campaignmulticomp":
        from modules.campaign_compare_multi import build_multi_compare

        try:
            return build_multi_compare()
        except Exception as e:
            return f"Errore Campaign Multi-Compare: {e}"

    # ---------------------------------------------------------
    # Default
    # ---------------------------------------------------------
    return "Comando campaign non riconosciuto."
