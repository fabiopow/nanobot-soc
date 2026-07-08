# modules/hunt/hunt_summary.py
import requests
import logging
import json
from modules import threat_hunting as hunting
from modules.hunt import hunt_core as core
from modules.hunt import hunt_trace
from modules.hunt import hunt_deep
from modules.hunt import hunt_tunnel
# Rimossa l'importazione problematica di intelligence.search_events

def _collect_raw(pattern):
    logging.info(f"🔍 [COLLECT-RAW] Interrogazione hunting.hunt per {pattern}...")
    
    # Chiamata alla tua funzione ultra-hardened
    results_per_ip = hunting.hunt(pattern)

    if not results_per_ip:
        logging.warning(f"⚠️ [COLLECT-RAW] Nessun risultato da hunting.hunt per {pattern}")
        return [], None, [], []

    # ESTRAZIONE CRITICA: 
    # hunting.hunt restituisce [{'ip':..., 'raw':[...]}, ...]
    # Noi dobbiamo estrarre TUTTI gli eventi raw in una lista piatta per i moduli successivi
    all_raw_events = []
    for entry in results_per_ip:
        if "raw" in entry and isinstance(entry["raw"], list):
            all_raw_events.extend(entry["raw"])

    if not all_raw_events:
        logging.warning("⚠️ [COLLECT-RAW] Risultati trovati ma zero eventi RAW estratti.")
        return [], None, [], []

    logging.info(f"📊 [COLLECT-RAW] Recuperati {len(all_raw_events)} eventi totali spacchettati.")

    # TRACE - Ora riceve la lista piatta corretta
    top = core.pick_top_attacker(all_raw_events)
    if top:
        top["all_events"] = all_raw_events

    # DEEP
    shadows = hunt_deep.identify_shadow_endpoints(all_raw_events)

    # TUNNEL
    quic_tun = hunt_tunnel.detect_quic_tunnel(all_raw_events)

    return all_raw_events, top, shadows, quic_tun

def _build_summary_report(pattern, correlated):
    report = "🛡️ HUNT SUMMARY — ULTRA EXECUTIVE\n"
    report += "────────────────────────────────────\n\n"
    report += f"Pattern analizzato: `{pattern}`\n"
    report += f"Entità correlate: {len(correlated)}\n\n"

    top = correlated[:5]
    for idx, c in enumerate(top, start=1):
        label = core.classify_label(c["class"])
        report += f"{idx}) {c['badge']} — {c['ip']}\n"
        report += f"   Classe: {label}\n"
        report += f"   Super‑Score: {c['super_score']:.1f}/100\n"
        report += "   Moduli: "
        mods = []
        if c["trace_score"] > 0:
            mods.append(f"trace({c['trace_score']:.1f})")
        if c["deep_score"] > 0:
            mods.append(f"deep({c['deep_score']:.1f})")
        if c["tunnel_score"] > 0:
            mods.append(f"tunnel({c['tunnel_score']:.1f})")
        report += ", ".join(mods) if mods else "nessuno\n"
        report += "\n"
        if c["patterns"]:
            report += "   Pattern chiave:\n"
            for p in c["patterns"]:
                report += f"   • {p}\n"
        if c["mitre"]:
            report += "   MITRE:\n"
            for m in c["mitre"]:
                report += f"   • {m}\n"
        report += "\n"

    report += "🏁 *Raccomandazione executive generale*\n"
    report += (
        "• Concentrarsi sugli IP con livello CRITICAL/HIGH.\n"
        "• Correlare con PCAP, processi host e timeline eventi.\n"
        "• Valutare isolamento per gli Internal Shadow Actor con Super‑Score elevato.\n"
    )
    return report

def _build_detail_report(pattern, correlated):
    report = "🔍 HUNT DETAIL — ANALYST VIEW\n"
    report += "────────────────────────────────────\n\n"
    report += f"Pattern analizzato: `{pattern}`\n"
    report += f"Entità correlate: {len(correlated)}\n\n"

    for c in correlated:
        label = core.classify_label(c["class"])
        report += f"{c['badge']} {c['ip']} — {label}\n"
        report += f"Super‑Score: {c['super_score']:.1f}/100\n"
        report += f"Trace score:  {c['trace_score']:.1f}\n"
        report += f"Deep score:   {c['deep_score']:.1f}\n"
        report += f"Tunnel score: {c['tunnel_score']:.1f}\n"
        if c["patterns"]:
            report += "Pattern:\n"
            for p in c["patterns"]:
                report += f"  • {p}\n"
        if c["mitre"]:
            report += "MITRE:\n"
            for m in c["mitre"]:
                report += f"  • {m}\n"
        report += "\n"
    return report

def handle_huntreport(parts, send_message):
    if len(parts) < 3:
        return "Uso: /huntreport <pattern> <summary|detail>"

    pattern = parts[1].lower().strip()
    mode = parts[2].lower().strip()

    events, top_trace, shadows, quic_tun = _collect_raw(pattern)
    if not events:
        send_message(f"Nessun evento trovato per il pattern `{pattern}`")
        return None

    correlated = core.correlate_entities(top_trace, shadows, quic_tun)
    if not correlated:
        send_message("Nessuna entità significativa da correlare nel pattern corrente.")
        return None

    if mode == "summary":
        report = _build_summary_report(pattern, correlated)
    elif mode == "detail":
        report = _build_detail_report(pattern, correlated)
    else:
        return "Uso: /huntreport <pattern> <summary|detail>"

    send_message(report)
    return None

def get_ai_analyst_insight(data_summary):
    """
    Chiamata opzionale a Gemini per una narrativa evoluta.
    """
    # Esempio di prompt inviato a Gemini
#     # prompt = """
#     Analizza come esperto SOC i seguenti dati di hunting:
#     Host: {data_summary['ip']}
#     Eventi Totali: {data_summary['count']}
#     Scope: {data_summary['traffic_scope']}
#     Top Signatures: {data_summary['signatures'][:3]}
#     DNS Ratio: {data_summary.get('dns_ratio', 'N/A')}%
#     
#     Fornisci una narrativa di massimo 3 righe per l'analista, 
#     evidenziando se il traffico sembra legittimo (es. Telegram, Web) 
#     o se ci sono segnali di esfiltrazione/tunneling.
#     """
    
    # Qui chiameresti la tua funzione esistente: return ask_gemini(prompt)
    # Per ora restituiamo una logica pre-formattata evoluta
    return None 

def generate_final_report(top_attacker, shadows, quic_tun):
    """
    Compone la narrativa finale per l'analista.
    """
    # 1. Recuperiamo la narrativa hardcoded (quella veloce)
    base_narrative = generate_analyst_narrative(top_attacker, shadows, quic_tun)
    
    # 2. Integrazione con i risultati OSINT (se disponibili)
    # Se l'IP è Telegram, Google, AWS, lo segnaliamo subito
    narrative_ext = "\n💡 **SOC STRATEGY:**\n"
    if "telegram" in str(top_attacker.get('signatures')).lower() or "149.154" in top_attacker.get('ip', ''):
        narrative_ext += "✅ Traffico identificato come messaggistica (Telegram). Probabile uso legittimo."
    elif top_attacker.get('traffic_scope') == "EXTERNAL":
        narrative_ext += "🔍 L'host comunica con l'esterno su porte non standard. Verificare processi attivi."
    else:
        narrative_ext += "🟢 Attività confinata alla rete locale. Monitorare per scansioni interne."

    return base_narrative + narrative_ext

# import logging
from modules.ai_dispatcher import AIDispatcher

def get_ai_hunt_insight(top_attacker, shadows, quic_tun):
    """
    Sfrutta AIDispatcher per ottenere un commento IA sui dati di hunting.
    """
    dispatcher = AIDispatcher()
    if not dispatcher.api_key:
        return "\n⚠️ **AI INSIGHT**: Chiave API non configurata."

    # ip = top_attacker.get('ip', 'Unknown')
    # count = top_attacker.get('count', 0)
    # scope = top_attacker.get('traffic_scope', 'LOCAL')
    # signatures = ", ".join(top_attacker.get('signatures', []))[:150]
    # dns_ratio = top_attacker.get('dns_ratio', 0)
    
    prompt = """
    Identità: Senior SOC Analyst. Analisi Hunting per IP: {ip}.
    - Scope: {scope} ({count} eventi totali)
    - DNS Ratio: {dns_ratio:.1f}% 
    - Firme rilevate: {signatures}
    - Shadow Endpoints: {len(shadows)}
    - Tunneling QUIC/UDP: {'RILEVATO' if quic_tun else 'Assente'}

    ISTRUZIONI:
    Fornisci un'analisi di 2 righe. Se il traffico sembra lecito (es. Telegram, AWS, Web standard), 
    indicalo come NOMINALE. Se il DNS Ratio è > 30% o ci sono tunnel, dichiara il SOSPETTO esfiltrazione.
    """

    headers = {
        "Authorization": f"Bearer {dispatcher.api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "http://localhost:8000",
        "X-Title": "Nanobot SOC Hunting"
    }

    try:
        response = requests.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers=headers,
            json={
                "model": dispatcher.model_id,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.3
            },
            timeout=30
        )
        response.raise_for_status()
        ai_res = response.json()['choices'][0]['message']['content'].strip()
        return f"\n🧠 **AI ANALYST INSIGHT**\n{ai_res}"
    except Exception as e:
        import logging
        logging.error(f"Errore AI Hunting: {e}")
        return "\n⚠️ **AI INSIGHT**: Timeout o errore API (Modello: " + dispatcher.model_id + ")"

# --- Modifica la funzione che stampa il report finale ---
def generate_analyst_narrative(top_attacker, shadows, quic_tun):
    """
    Genera il brief per l'analista (Hardcoded + IA).
    """
    # 1. Narrativa Hardcoded (Veloce e sicura)
    ip = top_attacker.get('ip', 'Unknown')
    scope = top_attacker.get('traffic_scope', 'LOCAL')
    
    brief = "🧠 **ANALYSIS BRIEF**\n"
    if scope == "EXTERNAL":
        brief += f"• **Perimetro:** {ip} comunica con l'esterno (POTENZIALE ESFILTRAZIONE).\n"
    else:
        brief += f"• **Perimetro:** {ip} traffico confinato in LAN (MOVIMENTO LATERALE).\n"
    
    if top_attacker.get('dns_ratio', 0) > 40:
        brief += "• **Alert DNS:** Volume query anomalo, possibile tunnel.\n"

    # 2. Integrazione IA (Chiamata a Gemini tramite OpenRouter)
    ai_insight = get_ai_hunt_insight(top_attacker, shadows, quic_tun)
    
    return brief + ai_insight
