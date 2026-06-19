# modules/story_mode.py

# Dizionario di Intelligence per arricchire la narrativa
ASSET_INTELLIGENCE = {
    "149.154.166.110": "Infrastruttura Telegram (Data Center)",
    "208.95.112.1": "Servizio IP-API (Geolocalizzazione/Check Rete)",
    "192.168.1.254": "Gateway Locale / DNS Primario",
    "193.0.6.150": "RIPE NCC (Servizi Core Internet)",
    "34.117.59.81": "Google Cloud / Check IP Esterno"
}

def build_story(ctx, events, extracted=None, mitre=None, ja3=None, ja3s=None, timeline=None):
    """
    Genera una narrativa SOC-grade basata sui dati analizzati.
    Sincronizzato con l'Anti-None Engine v6.4
    """
    story = []
    if not events:
        return ["_Nessun dato disponibile per generare una storia._"]

    # --- 1. CONTESTO & TARGET ---
    is_internal = False
    target_ip = "Target"
    if isinstance(ctx, dict):
        is_internal = ctx.get("is_internal", False)
        target_ip = ctx.get("target", "Target")

    story.append(f"🔍 **Rapporto Analisi SOC per `{target_ip}`**")
    story.append("---")

    # --- 2. IDENTIFICAZIONE ATTORI E DESTINAZIONI ---
    dest_stats = {}
    known_assets = []
    for e in events:
        dst = e.get("dest_ip")
        if dst:
            dest_stats[dst] = dest_stats.get(dst, 0) + 1
            if dst in ASSET_INTELLIGENCE and ASSET_INTELLIGENCE[dst] not in known_assets:
                known_assets.append(ASSET_INTELLIGENCE[dst])

    # --- 3. ANALISI DEL FLUSSO ---
    # Controlliamo se tra le destinazioni c'è qualcosa di NON privato
    has_external_dst = any(not str(dst).startswith(("192.168.", "10.", "172.16.", "127.")) for dst in dest_stats.keys())

    if is_internal and not has_external_dst:
        story.append(f"🏠 **Traffico LAN**: L'attività di `{target_ip}` è confinata entro il perimetro locale.")
    elif has_external_dst:
        story.append(f"🌐 **Traffico WAN**: L'host `{target_ip}` sta comunicando con nodi esterni alla rete locale.")
    else:
        story.append("❓ **Flusso Misto**: Rilevata attività ibrida locale/esterna.")
    # --- 4. PROTOCOLLI & ATTIVITÀ (Sincronizzato con Anti-None) ---
    proto_list = list(set([str(e.get("app_proto") or e.get("event_type") or "FLOW").upper() for e in events]))
    if "NONE" in proto_list: proto_list.remove("NONE") # Pulizia finale
    
    story.append(f"⚙️ **Protocolli**: L'host utilizza principalmente `{', '.join(proto_list)}`.")

    # --- 5. SURICATA & SECURITY POSTURE ---
    alerts = [e for e in events if e.get("event_type") == "alert"]
    if alerts:
        unique_sigs = list(set([a.get("signature") or a.get("alert", {}).get("signature") for a in alerts]))
        severity = "🔴 ALTA" if any(int(a.get("alert", {}).get("severity", 3)) <= 1 for a in alerts) else "🟡 MEDIA"
        story.append(f"⚠️ **Rilevamenti**: Rilevati {len(alerts)} alert ({severity}).")
        story.append(f"📌 **Firme principali**: `{unique_sigs[0]}`" + (f" (+{len(unique_sigs)-1} altre)" if len(unique_sigs) > 1 else ""))
    else:
        story.append("✅ **Sicurezza**: Non sono state rilevate firme di attacco o violazioni note.")

    # --- 6. CONCLUSIONE STRATEGICA ---
    story.append("\n**Verdetto SOC:**")
    if alerts and not is_internal:
        story.append("🔴 L'attività indica un possibile tentativo di ricognizione o esfiltrazione verso servizi esterni. Si consiglia di isolare l'host o approfondire i log HTTP/TLS.")
    elif "IP-API" in str(known_assets) or "Telegram" in str(known_assets):
        story.append("🟢 Attività di routine legata a servizi di messaggistica o check di connettività. Comportamento coerente con un client standard.")
    else:
        story.append("⚪ Attività generica. Monitoraggio standard consigliato.")

    return story
