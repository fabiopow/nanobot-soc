from .hunt_radar import get_unified_context

def get_top_domains(lookback=10, limit=20, scope="all"):
    """
    Estrae i domini più visitati (DNS e TLS SNI) sfruttando il motore unificato.
    """
    # Chiamiamo il motore (che abbiamo appena testato e funziona!)
    ctx = get_unified_context(lookback=lookback, scope=scope)
    
    if not ctx.domains:
        return f"🌐 **TOP DOMAINS**\n\n⚠️ Nessun dominio rilevato negli ultimi {lookback} minuti."

    report = [
        f"🌐 **TOP DOMAINS (Last {lookback}m)**",
        f"📊 Eventi analizzati: {ctx.total_events}",
        "--------------------------"
    ]

    # Prendiamo i domini più comuni
    # ctx.domains è un Counter() popolato da get_unified_context
    top_list = ctx.domains.most_common(limit)

    for i, (domain, count) in enumerate(top_list, 1):
        # Un tocco di pulizia per rendere i domini cliccabili ma sicuri
        report.append(f"{i}. `{domain}` ({count} hit)")

    report.append("--------------------------")
    report.append(f"🔎 _Totale domini unici: {len(ctx.domains)}_")
    
    return "\n".join(report)
