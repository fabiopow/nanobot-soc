# ---------------------------------------------------------
# ENTERPRISE HEATMAP ENGINE + NARRATIVE (SOC-ANALYST HUMAN STYLE)
# ---------------------------------------------------------



# ---------------------------------------------------------
# ASCII BAR
# ---------------------------------------------------------
def bar(count, max_count, width=30):
    if max_count == 0:
        return ""
    filled = int((count / max_count) * width)
    return "█" * filled + "░" * (width - filled)


# ---------------------------------------------------------
# SEVERITY ICONS
# ---------------------------------------------------------
SEV_ICON = {1: "🔥", 2: "🟧", 3: "🟨", 0: "⚪"}


# ---------------------------------------------------------
# ITERATORE EVENTI ALERT
# ---------------------------------------------------------
def iter_alert_events(events):
    for e in events:
        alert = e.get("alert")
        if not alert:
            continue
        sig = alert.get("signature")
        if not sig:
            continue
        yield e, alert, sig


# ---------------------------------------------------------
# NARRATIVE ENGINE — SOC ANALYST HUMAN STYLE (GLOBAL)
# ---------------------------------------------------------
def build_narrative(stats):
    """
    Narrativa SOC-grade completa, discorsiva, ragionata e umana.
    """

    ordered = sorted(stats.items(), key=lambda x: (-x[1]["max_sev"], -x[1]["count"]))
    total_events = sum(v["count"] for v in stats.values())

    top_sig, top_data = ordered[0]
    top_pct = round((top_data["count"] / total_events) * 100, 1)

    signatures = list(stats.keys())

    telegram_sigs = [s for s in signatures if "Telegram" in s]

    tls_sigs = [
        s for s in signatures
        if ("TLS" in s or "invalid" in s or "record" in s)
        and "DNS" not in s
    ]

    dns_sigs = [
        s for s in signatures
        if ("DNS Query" in s or "rrname" in s or "TLD" in s or ".cfd" in s)
    ]

    stream_sigs = [s for s in signatures if "STREAM" in s]

    telegram_pct = round(sum(stats[s]["count"] for s in telegram_sigs) / total_events * 100, 1) if telegram_sigs else 0
    tls_pct = round(sum(stats[s]["count"] for s in tls_sigs) / total_events * 100, 1) if tls_sigs else 0
    dns_pct = round(sum(stats[s]["count"] for s in dns_sigs) / total_events * 100, 1) if dns_sigs else 0

    avg_sev = sum(v["max_sev"] for v in stats.values()) / len(stats)
    if avg_sev <= 1.5:
        risk = "Basso"
    elif avg_sev <= 2.5:
        risk = "Medio"
    else:
        risk = "Basso/Medio (volume elevato, severità bassa)"

    lines = []
    lines.append("📘 *Analisi della Campagna*")
    lines.append("──────────────────────────────────────────────")

    # Executive Summary
    lines.append("**Executive Summary**")
    lines.append(
        f"Il traffico è quasi tutto concentrato su *{top_sig}*, "
        f"che da sola rappresenta il {top_pct}% della campagna. "
        "Non è un picco isolato: è un comportamento costante e ripetitivo. "
        "La severità è bassa, ma il volume è alto — ed è proprio questo il tipo di pattern "
        "che merita un’occhiata più attenta."
    )
    lines.append("")

    # Distribuzione e Dominanza
    lines.append("**Distribuzione e Dominanza**")
    if telegram_sigs:
        lines.append(f"• Il cluster Telegram pesa parecchio: **{telegram_pct}%** del totale.")
    if tls_sigs:
        lines.append(f"• Le anomalie TLS rappresentano circa **{tls_pct}%** degli eventi.")
    if dns_sigs:
        lines.append(f"• Le anomalie DNS sono meno frequenti (**{dns_pct}%**), ma interessanti.")
    if stream_sigs:
        lines.append(f"• Presenti **{len(stream_sigs)}** signature STREAM (instabilità TCP).")
    lines.append("")

    # Indicatori di Anomalia
    lines.append("**Indicatori di Anomalia**")
    if telegram_pct > 40:
        lines.append("• Volume Telegram molto superiore al baseline atteso.")
    if tls_pct > 10:
        lines.append("• Anomalie TLS ricorrenti (invalid record type).")
    if dns_pct > 1:
        lines.append("• Query DNS verso TLD rari (.cfd).")
    if stream_sigs:
        lines.append("• Instabilità TCP (STREAM anomalies).")
    lines.append("")

    # Cosa sta succedendo davvero
    lines.append("**Cosa sta succedendo davvero**")
    if telegram_sigs:
        lines.append(
            "Il cluster Telegram è enorme. Quando vedo così tanto traffico verso Telegram API, "
            "mi chiedo sempre se sia un’app legittima o qualcosa che sta usando Telegram come canale alternativo."
        )
    if tls_sigs:
        lines.append(
            "Le anomalie TLS (come *invalid record type*) non sono normali in un traffico pulito. "
            "Di solito indicano handshake incompleti, librerie non standard o tentativi di offuscamento."
        )
    if stream_sigs:
        lines.append(
            "Le anomalie STREAM indicano che le sessioni TCP non sono proprio stabili. "
            "Potrebbe essere un’app che non gestisce bene le connessioni, oppure uno script automatizzato."
        )
    if dns_sigs:
        lines.append(
            "Le query DNS verso TLD rari come *.cfd* non sono necessariamente malevole, "
            "ma non sono nemmeno comuni. Insieme al resto del quadro diventano un tassello interessante."
        )
    lines.append("")

    # Possibili Scenari
    lines.append("**Possibili Scenari**")
    lines.append("– traffico Telegram legittimo (client, app, bot personali)")
    lines.append("– applicazioni di terze parti che usano Telegram come backend")
    lines.append("– script o automazioni che inviano dati periodicamente")
    lines.append("– bot/malware che usa Telegram come canale C2 (non raro)")
    lines.append("")

    # Valutazione del rischio
    lines.append("**Come lo interpreto**")
    lines.append(
        f"Il rischio complessivo è **{risk}**. "
        "Non ci sono indicatori di compromissione evidenti, ma il volume è troppo alto "
        "per archiviarlo come “normale” senza verificare chi sta generando questo traffico."
    )
    lines.append("")

    # Raccomandazioni
    lines.append("**Cosa farei io adesso**")
    lines.append("1. Guarderei quali host stanno parlando con Telegram: `/campaignmap <ip>`.")
    lines.append("2. Controllerei se il pattern è costante o a picchi: `/campaignmap 24h`.")
    lines.append("3. Verificherei se quei dispositivi dovrebbero davvero usare Telegram.")
    lines.append("4. Se vedo un host insolito, quello diventa il mio pivot.")
    lines.append("5. Correlerei domini/SNI con `/campaignmap domain`.")

    return "\n".join(lines)


# ---------------------------------------------------------
# NARRATIVE ENGINE — PER HOST
# ---------------------------------------------------------
def build_narrative_for_ip(stats, ip):
    """
    Narrativa SOC-grade per un singolo host.
    """

    ordered = sorted(stats.items(), key=lambda x: (-x[1]["max_sev"], -x[1]["count"]))
    total_events = sum(v["count"] for v in stats.values())

    top_sig, top_data = ordered[0]
    top_pct = round((top_data["count"] / total_events) * 100, 1)

    signatures = list(stats.keys())

    telegram_sigs = [s for s in signatures if "Telegram" in s]

    tls_sigs = [
        s for s in signatures
        if ("TLS" in s or "invalid" in s or "record" in s)
        and "DNS" not in s
    ]

    dns_sigs = [
        s for s in signatures
        if ("DNS Query" in s or "rrname" in s or "TLD" in s or ".cfd" in s)
    ]

    stream_sigs = [s for s in signatures if "STREAM" in s]

    telegram_pct = round(sum(stats[s]["count"] for s in telegram_sigs) / total_events * 100, 1) if telegram_sigs else 0
    tls_pct = round(sum(stats[s]["count"] for s in tls_sigs) / total_events * 100, 1) if tls_sigs else 0
    dns_pct = round(sum(stats[s]["count"] for s in dns_sigs) / total_events * 100, 1) if dns_sigs else 0

    avg_sev = sum(v["max_sev"] for v in stats.values()) / len(stats)
    if avg_sev <= 1.5:
        risk = "Basso"
    elif avg_sev <= 2.5:
        risk = "Medio"
    else:
        risk = "Basso/Medio (volume elevato, severità bassa)"

    lines = []
    lines.append(f"📘 *Analisi dell'host `{ip}`*")
    lines.append("──────────────────────────────────────────────")

    # Executive Summary
    lines.append("**Executive Summary**")
    lines.append(
        f"L'host `{ip}` è dominato da *{top_sig}*, "
        f"che da sola rappresenta il {top_pct}% degli eventi locali. "
        "Il comportamento è ripetitivo e definisce il profilo di questo dispositivo."
    )
    lines.append("")

    # Distribuzione e Dominanza
    lines.append("**Distribuzione e Dominanza**")
    if telegram_sigs:
        lines.append(f"• Traffico Telegram locale: **{telegram_pct}%** degli eventi.")
    if tls_sigs:
        lines.append(f"• Anomalie TLS: **{tls_pct}%** degli eventi dell'host.")
    if dns_sigs:
        lines.append(f"• Anomalie DNS: **{dns_pct}%** del totale locale.")
    if stream_sigs:
        lines.append(f"• Signature STREAM presenti: **{len(stream_sigs)}**.")
    lines.append("")

    # Indicatori di Anomalia
    lines.append("**Indicatori di Anomalia**")
    if telegram_pct > 0:
        lines.append("• L'host comunica con servizi legati a Telegram.")
    if tls_pct > 0:
        lines.append("• L'host genera anomalie TLS (invalid record type).")
    if dns_pct > 0:
        lines.append("• L'host effettua query DNS verso TLD rari (.cfd).")
    if stream_sigs:
        lines.append("• Instabilità TCP (STREAM anomalies).")
    if not (telegram_pct or tls_pct or dns_pct or stream_sigs):
        lines.append("• Nessun indicatore di anomalia evidente oltre al volume degli alert.")
    lines.append("")

    # Cosa sta succedendo davvero
    lines.append("**Cosa sta succedendo davvero**")
    lines.append(
        "Questo host concentra il proprio profilo di rischio su poche signature ricorrenti. "
        "Il fatto che le stesse categorie di alert si ripetano suggerisce un comportamento "
        "abbastanza stabile, ma non necessariamente legittimo."
    )
    if tls_sigs:
        lines.append(
            "Le anomalie TLS indicano che qualcosa nelle sessioni cifrate non è pulito: "
            "potrebbe essere un client non standard, una libreria custom o un tentativo di offuscamento."
        )
    if dns_sigs:
        lines.append(
            "Le query DNS verso TLD rari non sono comuni per un host generico: "
            "vale la pena capire quale applicazione le genera."
        )
    lines.append("")

    # Possibili scenari
    lines.append("**Possibili Scenari**")
    lines.append("– applicazione legittima che usa servizi esterni in modo intensivo")
    lines.append("– script o automazione che gira su questo host")
    lines.append("– componente che usa canali cifrati non standard")
    lines.append("– possibile uso come nodo di comunicazione o C2 in caso di contesto sospetto")
    lines.append("")

    # Valutazione del rischio
    lines.append("**Come lo interpreto**")
    lines.append(
        f"Per questo host il rischio percepito è **{risk}**. "
        "Non è un host da ignorare: il pattern è troppo definito per essere archiviato senza verifica."
    )
    lines.append("")

    # Raccomandazioni operative
    lines.append("**Cosa farei io adesso su questo host**")
    lines.append("1. Verificare il ruolo del dispositivo (server, client, appliance).")
    lines.append("2. Controllare quali processi generano il traffico verso i domini coinvolti.")
    lines.append("3. Se l'host non dovrebbe usare questi servizi, trattarlo come pivot.")
    lines.append("4. Correlare la timeline con `/campaignmap 24h`.")
    lines.append("5. Se necessario, approfondire con PCAP o log applicativi locali.")

    return "\n".join(lines)


# ---------------------------------------------------------
# HEATMAP GLOBALE
# ---------------------------------------------------------
def heatmap_global(events):
    stats = {}

    for e, alert, sig in iter_alert_events(events):
        sev = alert.get("severity", 0)
        if sig not in stats:
            stats[sig] = {"count": 0, "max_sev": sev}
        stats[sig]["count"] += 1
        stats[sig]["max_sev"] = max(stats[sig]["max_sev"], sev)

    if not stats:
        return "_Nessuna signature disponibile._"

    max_count = max(v["count"] for v in stats.values())
    ordered = sorted(stats.items(), key=lambda x: (-x[1]["max_sev"], -x[1]["count"]))

    lines = []
    lines.append("🗺️ *Campaign Heatmap (Signature → Count)*")
    lines.append("──────────────────────────────────────────────\n")

    for sig, data in ordered[:20]:
        icon = SEV_ICON.get(data["max_sev"], "⚪")
        lines.append(f"{icon} *{sig}*")
        lines.append(f"   SEV `{data['max_sev']}` • COUNT `{data['count']}`")
        lines.append(f"   {bar(data['count'], max_count)}\n")

    lines.append(build_narrative(stats))

    return "\n".join(lines)


# ---------------------------------------------------------
# HEATMAP PER IP (con narrativa)
# ---------------------------------------------------------
def heatmap_for_ip(events, ip):
    stats = {}

    for e, alert, sig in iter_alert_events(events):
        if e.get("src_ip") != ip and e.get("dest_ip") != ip:
            continue
        sev = alert.get("severity", 0)
        if sig not in stats:
            stats[sig] = {"count": 0, "max_sev": sev}
        stats[sig]["count"] += 1
        stats[sig]["max_sev"] = max(stats[sig]["max_sev"], sev)

    if not stats:
        return f"_Nessun evento per `{ip}`._"

    max_count = max(v["count"] for v in stats.values())
    ordered = sorted(stats.items(), key=lambda x: (-x[1]["max_sev"], -x[1]["count"]))

    lines = []
    lines.append(f"🗺️ *Campaign Heatmap per `{ip}`*")
    lines.append("──────────────────────────────────────────────\n")

    for sig, data in ordered[:20]:
        icon = SEV_ICON.get(data["max_sev"], "⚪")
        lines.append(f"{icon} *{sig}*")
        lines.append(f"   SEV `{data['max_sev']}` • COUNT `{data['count']}`")
        lines.append(f"   {bar(data['count'], max_count)}\n")

    # narrativa per-host
    lines.append(build_narrative_for_ip(stats, ip))

    return "\n".join(lines)


# ---------------------------------------------------------
# PLACEHOLDER FUNZIONI NON ANCORA IMPLEMENTATE
# ---------------------------------------------------------
def heatmap_by_hour(events):
    return "_Funzione non ancora implementata._"

def heatmap_by_mitre(events):
    return "_Funzione non ancora implementata._"

def heatmap_by_protocol(events):
    return "_Funzione non ancora implementata._"

def heatmap_by_host(events):
    """Heatmap distribuzione alert per host (IP sorgente)"""
    from collections import Counter
    
    if not events:
        return "⚠️ Nessun evento disponibile per la heatmap."
    
    # Conta eventi per IP sorgente
    host_counts = Counter()
    host_signatures = {}
    
    for ev in events:
        src_ip = ev.get("src_ip") or ev.get("flow", {}).get("src_ip")
        if not src_ip:
            continue
        
        host_counts[src_ip] += 1
        
        # Traccia le signature principali per ogni host
        sig = ev.get("alert", {}).get("signature", "N/A")
        if src_ip not in host_signatures:
            host_signatures[src_ip] = Counter()
        host_signatures[src_ip][sig] += 1
    
    if not host_counts:
        return "⚠️ Nessun IP sorgente trovato negli eventi."
    
    # Costruisci l'output
    lines = []
    lines.append("📊 **Heatmap Distribuzione Alert per Host**")
    lines.append("─" * 50)
    lines.append("")
    
    max_count = max(host_counts.values())
    sorted_hosts = host_counts.most_common(20)  # Top 20 host
    
    for host, count in sorted_hosts:
        # Barra proporzionale
        bar_len = int((count / max_count) * 30) if max_count > 0 else 0
        bar = "█" * bar_len + "░" * (30 - bar_len)
        
        # Signature principale
        top_sig = host_signatures[host].most_common(1)[0][0] if host_signatures[host] else "N/A"
        if len(top_sig) > 40:
            top_sig = top_sig[:37] + "..."
        
        lines.append(f"**{host}**")
        lines.append(f"  {bar} {count} alert")
        lines.append(f"  🎯 Top signature: `{top_sig}`")
        lines.append("")
    
    lines.append("─" * 50)
    lines.append(f"📈 **Totale host unici:** {len(host_counts)}")
    lines.append(f"📊 **Totale eventi:** {sum(host_counts.values())}")
    
    return "\n".join(lines)

def heatmap_by_domain(events):
    return "_Funzione non ancora implementata._"

def heatmap_matrix_signature_ip(events):
    return "_Funzione non ancora implementata._"

def heatmap_threshold(events, threshold):
    return "_Funzione non ancora implementata._"

def heatmap_time_window(events, hours):
    return "_Funzione non ancora implementata._"
