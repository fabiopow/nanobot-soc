import logging
import ipaddress
import re
import json
import traceback
import sys
from datetime import datetime
from modules.hunt.hunt_radar import format_radar_report, format_proto_report, format_alerts_report
from modules.hunt.hunt_domains import get_top_domains
from modules.narrative_engine import generate_narrative
from modules.profile import add_triage_links

# Importazione del nuovo motore v3.9 integrato
from modules.threat_hunting import hunt as core_hunt_engine

def clean_insight_text(text, scope, event_count):
    """Sanitizzazione e validazione logica della narrativa SOC."""
    if not text:
        return ""

    # Bug-Fix: Se l'AI ignora il traffico evidente
    if ("isolato" in text.lower() or "loopback" in text.lower()) and event_count > 0:
        return rf"📝 *Analisi Attività:* Rilevati {event_count} flussi attivi. L'host `{scope}` è operativo e risponde correttamente alle richieste di rete."

    # Rimozione residui JSON o log Windows non processati
    if "{" in text and '"event' in text:
        try:
            clean_match = re.search(r'"message":"(.*?)"', text)
            if clean_match:
                return f"📌 {clean_match.group(1)[:250]}..."
        except Exception:
            pass
        return rf"⚠️ Analisi tecnica complessa su {scope}. Consultare il Triage per i dettagli granulari."

    return text

def hunt_dispatcher(bot_context, message_obj, args=None):
    """
    Dispatcher V10.5 - INTEGRATED WITH THREAT_HUNTING V3.9 (OTX & Scope Aware)
    """
    clean_args = [str(a).lower() for a in args] if args else []

    # Identificazione utente per i log
    user = "Unknown"
    if hasattr(message_obj, 'from_user') and message_obj.from_user:
        user = message_obj.from_user.username or message_obj.from_user.first_name
    elif hasattr(message_obj, 'chat_id'):
        user = f"ChatID:{message_obj.chat_id}"

    logging.info(f"🔍 [HUNT] Analisi avanzata per @{user}")

    # --- SETUP PARAMETRI ---
    action = next((a for a in ["domains", "proto", "alerts", "stats", "radar"] if a in clean_args), "radar")
    lookback = 10
    for arg in clean_args:
        if arg.isdigit():
            lookback = int(arg)
            break

    scope = "all"
    raw_target = next((a for a in clean_args if "." in a or ":" in a or "/" in a), None)
    if raw_target:
        scope = raw_target
    elif "external" in clean_args:
        scope = "external"
    elif "local" in clean_args:
        scope = "local"

    try:
        # Chiamata al nuovo motore v3.9
        hunt_result = core_hunt_engine(scope)
       #logging.info(f"🧪 [DEBUG-DIAGNOSTIC] Attributi ctx: {dir(hunt_result[0] if isinstance(hunt_result, tuple) else hunt_result)}")

        # --- PARSING STRUTTURALE V3.9.2 (Risoluzione List Type) ---
        if isinstance(hunt_result, tuple):
            raw_events_list = hunt_result[0] if hunt_result else []
            cti_data = hunt_result[1] if len(hunt_result) > 1 else None
        else:
            raw_events_list = hunt_result if isinstance(hunt_result, list) else []
            cti_data = None

        events_count = len(raw_events_list)

        # Controllo di sicurezza reale sul numero di record estratti
        if events_count == 0:
            return r"⚠️ *NESSUN DATO TROVATO*" + "\n" + rf"Lo scope `{scope}` è silente negli ultimi {lookback}m."

        # Creiamo un oggetto Context fittizio per retrocompatibilità con i report successivi
        class LegacyContextAdapter:
            def __init__(self, events):
                from collections import Counter
                self.raw_events = events
                self.total_events = len(events)
                self.threat_level = 0
                self.network_scope = "EXTERNAL" if scope == "external" else ("LOCAL" if scope == "local" else "ALL")
                
                # Estrazione sicura del protocollo (gestisce stringhe, liste o anomalie)
                cleaned_protos = []
                for e in events:
                    if isinstance(e, dict):
                        p = e.get("proto", "N/A")
                        if isinstance(p, list):
                            p = p[0] if p else "N/A"  # Prende il primo elemento se è una lista
                        cleaned_protos.append(str(p))
                
                # Estrazione sicura del dest_ip
                cleaned_dest_ips = []
                for e in events:
                    if isinstance(e, dict):
                        d = e.get("dest_ip")
                        if d and d != scope:
                            if isinstance(d, list):
                                d = d[0] if d else None
                            if d:
                                cleaned_dest_ips.append(str(d))

                # Calcolo aggregazioni richieste dall'handler senza rischio unhashable
                self.proto_stats = Counter(cleaned_protos)
                self.peer_talkers = Counter(cleaned_dest_ips)

        # Sostituiamo ctx con l'adapter compatibile
        ctx = LegacyContextAdapter(raw_events_list)

        # Recupero dello Scope Network (Metadato v3.9)
        net_scope = getattr(ctx, 'network_scope', 'UNKNOWN').upper()

        # --- HEADER SOC V3.9 (Scope & Perimeter Aware) ---
        proto_mix = "Mix: " + ", ".join([f"{k} ({v})" for k, v in ctx.proto_stats.most_common(2)]) if ctx.proto_stats else "Mix: N/A"

        talkers_str = ""
        if scope not in ["all", "external", "local"]:
            talkers_list = [f"`{ip}`" for ip, count in ctx.peer_talkers.most_common(2)]
            if talkers_list:
                talkers_str = f" | 👥 **Talkers:** {', '.join(talkers_list)}"

        final_text = "🛰 **NANOBOT RADAR INTELLIGENCE v3.9**\n"
        final_text += "━━━━━━━━━━━━━━━━━━━━\n"
        final_text += f"⏱ *Lookback:* {lookback}m | 🎯 *Target:* `{scope.upper()}` ({net_scope}){talkers_str}\n"
        final_text += f"📊 {proto_mix}\n"
        final_text += "━━━━━━━━━━━━━━━━━━━━\n\n"

        # --- PANNELLO LIVE CTI ALIENVAULT (Se valorizzato da v3.9) ---
        if cti_data:
            final_text += "👽 **ALIENVAULT OTX INTEL**\n"
            final_text += f"• Indicatori Attivi: 🔴 {len(cti_data)} pulse rilevati\n"
            for pulse in cti_data[:2]:
                final_text += f"  - 📌 *Campaign:* {pulse.get('name', 'Unknown Threat')}\n"
            final_text += "━━━━━━━━━━━━━━━━━━━━\n\n"

        # --- REPORT CORE ---
        if action == "domains":
            return get_top_domains(lookback=lookback, scope=scope)

        if action == "proto":
            final_text += f"📊 **ANALISI PROTOCOLLI**\n{format_proto_report(ctx, lookback)}"
        elif action == "alerts":
            final_text += f"🚨 **DETEZIONI SICUREZZA**\n{format_alerts_report(ctx, lookback)}"
        else:
            final_text += f"{format_radar_report(ctx, lookback)}"

        # --- DNS INTELLIGENCE PANEL (v3.0) ---
        try:
            from modules.dns_tunnel_detector import dns_tunnel_score
            from collections import Counter

            final_text += "\n🧠 **DNS INTELLIGENCE (v3.0)**\n"
            final_text += "━━━━━━━━━━━━━━━━━━━━━━\n"

            dns_events = [
                e for e in raw_events_list
                if isinstance(e, dict) and (
                    e.get("event_type") == "dns" or
                    e.get("app_proto") == "dns" or
                    "dns" in str(e).lower() or
                    "rrname" in str(e).lower()
                )
            ]            

            if not dns_events:
                final_text += "📭 Nessuna attività DNS rilevata.\n"
            else:
                domains = []
                for e in dns_events:
                    if isinstance(e.get("dns"), dict):
                        q = e["dns"].get("rrname")
                        if q:
                            domains.append(q.lower())
                    if e.get("dns_query"):
                        domains.append(e.get("dns_query").lower())

                domain_count = Counter(domains)

                final_text += "📊 **DNS Summary**\n"
                final_text += f"• Query totali: {len(dns_events)}\n"
                final_text += f"• Domini unici: {len(domain_count)}\n"

                final_text += "\n🌐 **Top Domains (Risk-Aware)**\n"
                for dom, hits in domain_count.most_common(5):
                    score_data = dns_tunnel_score(dom, dom, [])
                    verdict = score_data.get("verdict", "N/A")
                    score = score_data.get("score", 0)

                    emoji = "🟢"
                    if score >= 60:
                        emoji = "🔴"
                    elif score >= 30:
                        emoji = "🟠"

                    final_text += f"• {dom} — {hits} hit — {emoji} {verdict} (Score: {score})\n"

                suspicious = [
                    d for d, c in domain_count.items()
                    if dns_tunnel_score(d, d, []).get("score", 0) >= 40
                ]

                final_text += "\n🧬 **DNS Tunneling Analysis**\n"
                if suspicious:
                    for dom in suspicious[:3]:
                        score_data = dns_tunnel_score(dom, dom, [])
                        final_text += (
                            f"• Dominio: {dom}\n"
                            f"  - Entropia: {score_data.get('entropy')}\n"
                            f"  - Structure: {score_data.get('structure')}\n"
                            f"  - Payload: {score_data.get('payload')}\n"
                            f"  - Frequency: {score_data.get('frequency')}\n"
                            f"  → TUNNEL SCORE: {score_data.get('score')}/100\n"
                            f"  → Verdetto: {score_data.get('verdict')}\n"
                        )
                else:
                    final_text += "• Nessun dominio sospetto rilevato.\n"

                final_text += "\n🛡️ **DNS Verdict**\n"
                if suspicious:
                    final_text += f"• Stato: 🟠 SOSPETTO ({len(suspicious)} domini)\n"
                else:
                    final_text += "• Stato: 🟢 NOMINALE\n"

        except Exception as dns_err:
            final_text += f"\n⚠️ DNS Intelligence non disponibile: {dns_err}\n"

        # --- ANALISI INVESTIGATIVA (Clone Estetico Profile) ---
        if scope not in ["all", "local", "external"]:
            final_text += "\n📝 Security Insights\n"
            try:
                target_events = [
                    e for e in raw_events_list
                    if str(e.get("src_ip")) == scope or str(e.get("dest_ip")) == scope
                ]

                raw_res = ""
                if target_events:
                    top_peers = [ip for ip, _ in ctx.peer_talkers.most_common(3)]
                    main_protos = [p for p, _ in ctx.proto_stats.most_common(3)]
                    context_hint = f"TARGET: {scope} | PEERS: {', '.join(top_peers)} | PROTOS: {', '.join(main_protos)}"

                    res = generate_narrative(
                        events=target_events,
                        target_ip=scope,
                        context_hint=context_hint,
                        score=ctx.threat_level if hasattr(ctx, 'threat_level') else 0
                    )

                    if isinstance(res, (list, tuple)) and len(res) > 0:
                        raw_res = res[0]
                    elif isinstance(res, str):
                        raw_res = res

                if raw_res and len(str(raw_res).strip()) > 10:
                    insight = str(raw_res).strip()
                    final_text += f"\n{insight}\n"
                else:
                    threat_lvl = ctx.threat_level if hasattr(ctx, 'threat_level') else 0
                    if threat_lvl > 50:
                        insight = f"⚠️ Alert: Rilevate anomalie comportamentali (Score: {threat_lvl})."
                    else:
                        insight = "✅ Analisi: Comportamento coerente con il profilo host."
                    final_text += f"  • {insight}\n"

            except Exception:
                final_text += "  • Analisi comportamentale non disponibile.\n"

            final_text += "───────────────\n"

            triage_raw = add_triage_links(scope, 0.0)
            if triage_raw:
                desc_map = {
                    "hunt": "Ispezione flussi",
                    "correlate_ip": "Analisi relazioni",
                    "osintip": "Reputation OSINT",
                    "whois": "Info proprietario"
                }
                found_cmds = []
                for line in triage_raw.split('\n'):
                    m = re.search(r'(/\w+)', line)
                    if m:
                        cmd = m.group(1)
                        if cmd in found_cmds: continue
                        found_cmds.append(cmd)
                        desc = desc_map.get(cmd.replace('/', ''), "Analisi dettagliata")
                        final_text += f"• {cmd} {scope} — {desc}\n"

        return final_text

    except Exception as e:
        print(f"CRITICAL HUNT DISPATCHER ERROR: {e}\n{traceback.format_exc()}", file=sys.stderr)
        return f"🚨 **ERRORE SISTEMA DISPATCHER:** `{str(e)}`"
