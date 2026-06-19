# modules/hunt/hunt_session_plus.py
import logging
import traceback
import modules.intelligence as intel
from modules.hunt import hunt_core as core
from modules.hunt import hunt_summary
from modules.intelligence import load_events

# Configurazione Logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

def _clean_str(s):
    """Pulisce stringhe da potenziali problemi di encoding Unicode"""
    if not s: return "N/D"
    try:
        return str(s).encode('utf-8', 'ignore').decode('utf-8')
    except:
        return "N/D"

def _make_hashable(obj):
    """Trasforma ricorsivamente liste in tuple per evitare TypeError"""
    if isinstance(obj, list):
        return tuple(_make_hashable(i) for i in obj)
    if isinstance(obj, dict):
        return {k: _make_hashable(v) for k, v in obj.items()}
    return obj

def _split_message(msg, limit=3500):
    """Spezza i messaggi lunghi per evitare il blocco di Telegram"""
    parts = []
    while len(msg) > limit:
        cut = msg.rfind("\n", 0, limit)
        if cut == -1: cut = limit
        parts.append(msg[:cut])
        msg = msg[cut:]
    parts.append(msg)
    return parts

def get_dynamic_badges(events, score):
    """[NEW v3.2] Genera badge parlanti basati sull'analisi comportamentale"""
    badges = []
    protos = set()
    for e in events:
        p = e.get("app_proto")
        if p: protos.add(p.lower())

    if "dns" in protos: badges.append("🌐 DNS_USER")
    if "quic" in protos: badges.append("⚡ QUIC_ACTIVE")
    if "tls" in protos or "http" in protos: badges.append("💻 WEB_TRAFFIC")
    if any(e.get("event_type") == "alert" for e in events): badges.append("🚨 TARGETED")
    
    if score > 75: badges.append("💀 CRITICAL")
    elif score > 40: badges.append("⚠️ SUSPICIOUS")
    else: badges.append("🛡️ CLEAN")
    
    return " | ".join(badges) if badges else "📝 ACTIVE_HOST"

def _aggregate_mitre_detailed(events):
    """[FIXED v3.2.1] Estrazione profonda dai metadati reali di Suricata"""
    mapping = {}
    for e in events:
        # 1. Estrazione ID Tecnica (strada lunga dai metadati)
        alert = e.get("alert", {})
        metadata = alert.get("metadata", {})
        mitre_ids = metadata.get("mitre_technique_id", [])
        
        # 2. Fallback su chiavi piatte se presenti
        if not mitre_ids:
            mitre_ids = e.get("mitre_ts", []) or e.get("mitre", [])

        # 3. Normalizzazione (se è una stringa singola, falla diventare lista)
        if isinstance(mitre_ids, str):
            mitre_ids = [mitre_ids]

        dst_ip = e.get("dest_ip") or e.get("flow", {}).get("dest_ip", "Unknown")
        
        if mitre_ids:
            for t in mitre_ids:
                t_clean = _clean_str(t)
                if t_clean not in mapping: mapping[t_clean] = set()
                mapping[t_clean].add(dst_ip)
    
    if not mapping: return "• Nessuna tecnica specifica rilevata negli eventi analizzati."
    
    lines = []
    for tech, ips in sorted(mapping.items()):
        ips_str = ", ".join(list(ips)[:3])
        lines.append(f"• `{tech}` → Target: `{ips_str}`")
    return "\n".join(lines)

def handle_huntsession_plus(parts, send_message):
    """EntryPoint Unificato Enterprise v3.2"""
    if len(parts) < 2:
        return send_message("🔍 **Uso:** `/huntsession+ <IP>`")

    pattern_raw = " ".join(parts[1:]).strip()
    pattern = pattern_raw.strip('"').strip("'")

    logging.info(f"🚀 [HUNT-SESSION+] Avvio analisi Enterprise v3.2 su: {pattern}")
    send_message(f"⏳ **Analisi profonda avviata su:** `{pattern}`\nCalcolo DNS Ratio e mappatura MITRE Target...")

    try:
        # 1. Raccolta dati
        raw_events, top_trace, shadows, quic_tun = hunt_summary._collect_raw(pattern)
        events = [e for e in (raw_events or []) if isinstance(e, dict)]
        
        if not events:
            return send_message(f"∅ Nessun evento trovato per `{pattern}`.")

        # 2. Correlazione Core
        correlated_raw = core.correlate_entities(top_trace or [], shadows or [], quic_tun or [])

        # 3. Analisi DNS Ratio & Score Boosting
        total_ev = len(events)
        dns_events = [e for e in events if e.get("app_proto") == "dns"]
        dns_count = len(dns_events)
        dns_ratio = (dns_count / total_ev) if total_ev > 0 else 0
        
        # Recupero base score dal main actor della correlazione
        base_score = 0
        if correlated_raw:
            try:
                base_score = max([c.get("super_score", 0) for c in correlated_raw if isinstance(c, dict)], default=0)
            except: base_score = 0

        # Ricalcolo dinamico v3.2 (Boosting)
        final_score = base_score
        if dns_ratio > 0.7 and dns_count > 100:
            final_score += 40  # Sospetto Tunneling/C2
        if dns_count > 1000:
            final_score += 30  # DNS Flooding/Exfiltration
            
        final_score = min(final_score, 100)
        # --- [NEW] Iniezione metadati per Narrativa ---
        if top_trace and isinstance(top_trace, list) and len(top_trace) > 0:
            # Passiamo il dns_ratio calcolato qui alla narrativa
            top_trace[0]['dns_ratio'] = dns_ratio * 100
        # 4. Generazione Badge e Icone
        badges = get_dynamic_badges(events, final_score)
        risk_icon = "🔴" if final_score > 70 else "🟠" if final_score > 30 else "🟢"

        # 5. Costruzione Report Narrativo
        report = "📘 **HUNTSESSION+ — ENTERPRISE REPORT v3.2**\n"
        report += "────────────────────────────────────\n\n"
        report += f"🎯 **Host:** `{pattern}`\n"
        report += f"🏷️ **Status:** `{badges}`\n"
        report += f"{risk_icon} **Risk Score:** {final_score:.1f}/100\n"
        report += f"📊 **Stats:** {total_ev} eventi | {dns_count} DNS ({dns_ratio:.1%})\n\n"

        # Sezione MITRE Dettagliata
        report += "🧬 **MITRE ATT&CK DETTAGLIATO**\n"
        report += _aggregate_mitre_detailed(events) + "\n\n"

        # Sezione Tunnel
        report += "🛰️ **HIDDEN FLOWS / QUIC DETECTOR**\n"
        if not quic_tun:
            report += "Nessun tunnel UDP/QUIC rilevato.\n"
        else:
            for t in quic_tun[:5]:
                t_c = core.normalize_quic_item(t)
                report += f"• `{t_c.get('dest_ip')}` ({t_c.get('proto')}) | Score: {t_c.get('score', 0):.2f}\n"

        # --- [NEW] GENERAZIONE NARRATIVA IBRIDA (HARDCODED + IA) ---
        try:
            # Estraiamo il primo peer rilevante
            main_peer = top_trace[0] if (top_trace and len(top_trace) > 0) else {"ip": pattern, "traffic_scope": "UNKNOWN"}
            
            # [IMPORTANTE] Passiamo il ratio calcolato dinamicamente per l'IA
            main_peer['dns_ratio'] = dns_ratio * 100 

            # Chiamata alla funzione narrativa in hunt_summary
            narrativa_analista = hunt_summary.generate_analyst_narrative(main_peer, shadows or [], bool(quic_tun))

            report += "\n" + narrativa_analista
        except Exception as e:
            logging.error(f"⚠️ Errore generazione narrativa: {e}")

        # 6. Invio finale
        logging.info(f"✅ [HUNT-SESSION+] Report generato per {pattern}")
        for p in _split_message(report):
            send_message(p)

    except Exception as e:
        logging.error(f"❌ [HUNT_PLUS_CRASH]: {traceback.format_exc()}")
        send_message(f"❌ **Errore Analisi:** `{_clean_str(str(e))}`")

    return None
