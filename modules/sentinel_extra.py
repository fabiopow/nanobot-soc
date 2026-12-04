# /opt/nanobot/modules/sentinel_extra.py

from modules.sentinel_engine import sentinel_scan, SentinelState
from modules.sentinel_bridge import update_sentinel_context
from modules.decision_engine import ContextSnapshot, SensorState, SystemState, TrafficState

# Suricata ES
from modules.intelligence_alert_es import extract_suricata_alerts, load_events_for_ip_es

# DNS / TLS wrappers
def dns_lookup(ip):
    return "Check /intel_dns for behavioral analysis"

def tls_lookup(ip):
    return "TLS fingerprinting active in logs"

# ============================================================
# MITRE MAPPING AVANZATO (con whitelist)
# ============================================================

KNOWN_GOOD_JA3 = {
    "72a589da586844d7f0818ce684948eea",
    "3a3ea8f8c4f0e0f8e3e0f8e3e0f8e3e0",
}

SURICATA_WHITELIST = [
    "ET INFO External IP Lookup Domain",
    "ET DNS Query for .cc TLD",
    "ET INFO TLS SNI",
    "ET INFO Session Traversal",
    "ET INFO Observed DNS Query",
]

DNS_WHITELIST = [
    "ipinfo.io",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "googleapis.com",
    "google.com",
]


class MITREAdvancedMapper:

    def __init__(self):
        self.mitre_map = {
            "process_creation": ("T1059", "Execution"),
            "powershell": ("T1059.001", "Execution"),
            "cmd.exe": ("T1059.003", "Execution"),
            "wget": ("T1105", "Command and Control"),
            "curl": ("T1105", "Command and Control"),
            "suspicious_dns": ("T1568", "Command and Control"),
            "dns_tunnel": ("T1071.004", "Command and Control"),
            "ja3_anomaly": ("T1573", "Encrypted C2"),
            "suricata_alert": ("T1040", "Network Sniffing"),
            "file_modification": ("T1005", "Collection"),
            "account_enum": ("T1087", "Discovery"),
            "privilege_escalation": ("T1068", "Privilege Escalation"),
        }

    def map_event(self, event):
        if not event:
            return None

        src = event.get("source")

        # ============================================================
        # 1. SYSMON
        # ============================================================
        if src == "sysmon":
            pname = event.get("image", "").lower()
            for key in self.mitre_map:
                if key in pname:
                    return self.mitre_map[key]

        # ============================================================
        # 2. SURICATA (Versione Blindata)
        # ============================================================
        if src == "suricata":
            sig = event.get("signature", "")
            if not sig:
                return None

            # A. Whitelist (Case Insensitive)
            if any(w.lower() in sig.lower() for w in SURICATA_WHITELIST):
                return None

            # B. Filtro Rumore di Rete (STREAM/TCP/INFO)
            # Questo elimina il 10/100 causato da anomalie TCP o log informativi
            noise_keywords = ["INFO", "Observed", "STREAM", "SYNACK", "TCP connection"]
            if any(k in sig for k in noise_keywords):
                return None

            # C. Mapping Mirato (Solo minacce reali)
            sig_lower = sig.lower()
            
            # Se è un Tunnel DNS o Cobalt Strike
            if "dns_tunnel" in sig_lower or "cobalt_strike" in sig_lower:
                return self.mitre_map.get("dns_tunnel")
            
            # Se è Malware o Exploit (Alert seri)
            if any(k in sig_lower for k in ["malware", "trojan", "exploit", "backdoor"]):
                return self.mitre_map.get("suricata_alert")

            # Se arriviamo qui, l'alert è sconosciuto. 
            # Invece di dare 10 punti (T1040), restituiamo None per evitare falsi positivi.
            return None

        # ============================================================
        # 3. DNS (Query comportamentali)
        # ============================================================
        if src == "dns":
            q = event.get("dns_query", "").lower()
            
            # Whitelist domini sicuri
            if any(w in q for w in DNS_WHITELIST):
                return None
            
            # Mapping solo su TLD palesemente usati per C2/Spam
            if q.endswith((".xyz", ".top", ".pw", ".click", ".link")):
                return self.mitre_map.get("suspicious_dns")

        # ============================================================
        # 4. TLS JA3
        # ============================================================
        if src == "tls":
            ja3 = event.get("ja3")
            # Se il fingerprint JA3 è sconosciuto, segnaliamo anomalia C2
            if ja3 and ja3 not in KNOWN_GOOD_JA3:
                return self.mitre_map.get("ja3_anomaly")

        return None

def build_mitre_heatmap(mapped_events):
    heatmap = {}
    for tech, tactic in mapped_events:
        heatmap.setdefault(tactic, []).append(tech)
    return heatmap


TACTIC_WEIGHTS = {
    "Execution": 20,
    "Privilege Escalation": 25,
    "Discovery": 10,
    "Command and Control": 30,
    "Collection": 15,
    "Network Sniffing": 10,
}

def mitre_risk_score(mapped_events):
    if not mapped_events:
        return 0

    score = 0
    seen_tactics = set() # Per non contare 100 volte la stessa tattica

    for tech, tactic in mapped_events:
        if tactic not in seen_tactics:
            score += TACTIC_WEIGHTS.get(tactic, 5)
            seen_tactics.add(tactic)

    # Chaining basato su tattiche UNICHE
    if len(seen_tactics) >= 2:
        score += 15
    if len(seen_tactics) >= 3:
        score += 25

    return min(score, 100)

# ============================================================
#  /sentinel_status
# ============================================================
def cmd_sentinel_status(bot, chat_id):
    report, stats = sentinel_scan()

    mapper = MITREAdvancedMapper()
    mapped = []
    all_events = []

    # Aggregazione dinamica e sicura dei sensori
    # Previene errori se stats non contiene una delle liste eventi
    for attr in ['sysmon_events', 'suricata_events', 'dns_events', 'tls_events']:
        source_events = getattr(stats, attr, [])
        if source_events and isinstance(source_events, list):
            for ev in source_events:
                if isinstance(ev, dict):
                    # Assegna la sorgente rimuovendo '_events' (es. sysmon_events -> sysmon)
                    ev["source"] = attr.replace("_events", "")
                    all_events.append(ev)

    # Mapping MITRE degli eventi aggregati
    for ev in all_events:
        res = mapper.map_event(ev)
        if res:
            mapped.append(res)

    mitre_risk = mitre_risk_score(mapped)
    mitre_tags = list(set(t for t, _ in mapped)) if mapped else []

    # Aggiornamento Decision Engine
    snapshot = ContextSnapshot(
        sensor_state=SensorState.OK,
        system_state=SystemState.HEALTHY,
        traffic_state=TrafficState.NORMAL
    )
    snapshot = update_sentinel_context(snapshot)

    emoji = {
        SentinelState.CLEAN: "🛡️",
        SentinelState.SUSPICIOUS: "🟡",
        SentinelState.CRITICAL: "🚨",
        SentinelState.UNKNOWN: "❓"
    }

    msg = [
        f"{emoji.get(snapshot.sentinel_state, '❓')} **SENTINEL STATUS**",
        "━━━━━━━━━━━━━━━━━━━━━━━━",
        f"• **Stato**: `{snapshot.sentinel_state.name}`",
        f"• **Risk Score**: `{snapshot.sentinel_risk}/100`",
        f"• **MITRE Risk**: `{mitre_risk}/100`",
        f"• **MITRE Tags**: `{', '.join(mitre_tags) if mitre_tags else 'None'}`",
        "",
        "⏱️ **Performance**:",
        f"• Osquery: `{stats.osquery_latency_ms}ms`",
        f"• Sysmon: `{stats.sysmon_latency_ms}ms`",
    ]

    bot.send_message(chat_id, "\n".join(msg), parse_mode="Markdown")

# ============================================================
#  /sentinel_forensics
# ============================================================
def cmd_sentinel_forensics(bot, chat_id):
    bot.send_chat_action(chat_id, 'typing')
    report, stats = sentinel_scan()

    mapper = MITREAdvancedMapper()
    mapped = []
    
    # Aggreghiamo tutto come in Status per un rischio MITRE completo
    all_events = []
    for attr in ['sysmon_events', 'suricata_events', 'dns_events', 'tls_events']:
        source_events = getattr(stats, attr, [])
        if source_events:
            for ev in source_events:
                if isinstance(ev, dict):
                    ev["source"] = attr.replace("_events", "")
                    all_events.append(ev)

    for ev in all_events:
        res = mapper.map_event(ev)
        if res:
            mapped.append(res)

    mitre_risk = mitre_risk_score(mapped)
    mitre_tags = list(set(t for t, _ in mapped)) if mapped else []

    msg = [
        "🧬 **SENTINEL FORENSICS**",
        "━━━━━━━━━━━━━━━━━━━━━━━━",
        "",
        "🔍 **Top Processi Volatili (Osquery):**"
    ]

    if stats.suspicious_processes:
        for p in stats.suspicious_processes[:5]:
            msg.append(f"• `{p.get('name','?')}` (PID {p.get('pid','?')})\n  └─ `{p.get('path','?')}`")
    else:
        msg.append("• Nessun processo sospetto in esecuzione.")

    msg.append("\n🧩 **Eventi Sysmon Recenti:**")
    if stats.sysmon_events:
        for ev in stats.sysmon_events[:5]:
            img = ev.get("image", "unknown")
            msg.append(f"• ID `{ev.get('id','?')}` | Risk `{ev.get('risk',0)}` | `{img.split('/')[-1]}`")
    else:
        msg.append("• Nessun evento Sysmon rilevante.")

    msg.append(f"\n🔥 **Risk Totale**: `{stats.risk_score}/100`")
    msg.append(f"🧩 **MITRE Risk**: `{mitre_risk}/100`")

    if mitre_tags:
        msg.append(f"🧬 **MITRE Tags**: `{', '.join(mitre_tags)}`")

    bot.send_message(chat_id, "\n".join(msg), parse_mode="Markdown")

# ============================================================
#  /sentinel_correlate <IP>
# ============================================================
def cmd_sentinel_correlate(bot, chat_id, ip: str):
    bot.send_chat_action(chat_id, 'typing')
    report, stats = sentinel_scan()

    mapper = MITREAdvancedMapper()
    mapped = []

    # --- Sysmon correlati ---
    for ev in stats.sysmon_events:
        if not isinstance(ev, dict):
            continue
        if ip in str(ev.get("command_line", "")) or ip in str(ev.get("image", "")):
            ev["source"] = "sysmon"
            res = mapper.map_event(ev)
            if res:
                mapped.append(res)

    # --- Suricata correlati (Mapping Integrato) ---
    try:
        raw_events = load_events_for_ip_es(ip)
        net_alerts = extract_suricata_alerts(raw_events)

        if net_alerts:
            for alert in net_alerts:
                # 1. Estrai firma
                sig = None
                if isinstance(alert, dict):
                    sig = alert.get("signature") or alert.get("alert", {}).get("signature")
                else:
                    sig = str(alert)

                if not sig: continue

                # 2. CONTROLLO WHITELIST (Il pezzo mancante!)
                # Se l'alert è in whitelist, non deve finire né nel messaggio né nel punteggio MITRE
                if any(w in sig for w in SURICATA_WHITELIST):
                    continue 

                # 3. MAPPING EFFETTIVO (Solo se ha passato la whitelist)
                # Creiamo un finto evento per il mapper
                fake_ev = {"source": "suricata", "signature": sig}
                res = mapper.map_event(fake_ev)
                if res:
                    mapped.append(res)

    except Exception as e:
        print(f"[DEBUG] Suricata mapping error: {e}")

    mitre_risk = mitre_risk_score(mapped)
    mitre_tags = list(set(f"{tech} ({tactic})" for tech, tactic in mapped)) if mapped else []

    msg = [
        f"🧠 **SENTINEL CORRELATION for {ip}**",
        "━━━━━━━━━━━━━━━━━━━━━━━━",
        "",
        "🔍 **Indicatori Host (Sentinel):**"
    ]

    # --- Processi correlati ---
    related_proc = [
        p for p in stats.suspicious_processes
        if isinstance(p, dict) and ip in str(p.get("cmdline", ""))
    ]

    if related_proc:
        for p in related_proc[:5]:
            msg.append(f"• `{p.get('name','?')}` (PID {p.get('pid','?')})\n  └─ `{p.get('cmdline','?')}`")
    else:
        msg.append("• Nessun match processi attivo.")

    # --- Sysmon correlati ---
    msg.append("\n🧩 **Eventi Sysmon correlati:**")
    related_sysmon = [
        ev for ev in stats.sysmon_events
        if isinstance(ev, dict) and (ip in str(ev.get("command_line", "")) or ip in str(ev.get("image", "")))
    ]

    if related_sysmon:
        for ev in related_sysmon[:5]:
            img = str(ev.get("image", "unknown")).split('/')[-1]
            msg.append(f"• ID `{ev.get('id','?')}` | Risk `{ev.get('risk',0)}` | `{img}`")
    else:
        msg.append("• Nessun evento Sysmon correlato.")

    # --- Suricata (Con Filtro Whitelist) ---
    msg.append("\n🌐 **Eventi Suricata:**")

    try:
        if net_alerts:
            unique = []
            seen = set()

            for a in net_alerts:
                sig = None
                if isinstance(a, dict):
                    sig = a.get("signature") or a.get("alert", {}).get("signature")
                else:
                    sig = str(a)

                if not sig: continue

                clean = sig.strip()
                
                # 1. Filtro Domini Generici
                if clean.startswith("DNS:"): continue
                
                # 2. Filtro Whitelist (NUOVO)
                # Impedisce di mostrare nel report alert che consideriamo sicuri
                if any(w in clean for w in SURICATA_WHITELIST):
                    continue

                if clean != "0" and len(clean) > 5 and clean not in seen:
                    unique.append(clean)
                    seen.add(clean)

            if unique:
                for s in unique[:5]:
                    msg.append(f"• `{s}`")
            else:
                msg.append("• Nessun alert rilevante (o whitelist attivo).")
        else:
            msg.append("• Nessun evento registrato.")

    except Exception as e:
        msg.append(f"• Errore Suricata: {e}")

    # --- DNS / TLS ---
    msg.append(f"\n🔎 **DNS**: `{dns_lookup(ip)}`")
    msg.append(f"🧬 **TLS**: `{tls_lookup(ip)}`")

    # --- Risk finale ---
    msg.append(f"\n🔥 **Host Risk Score**: `{stats.risk_score}/100`")
    msg.append(f"🧩 **MITRE Risk**: `{mitre_risk}/100`")

    if mitre_tags:
        # Usiamo i tag già mappati precedentemente
        msg.append(f"🧬 **MITRE Tags**: `{', '.join(mitre_tags)}`")

    bot.send_message(chat_id, "\n".join(msg), parse_mode="Markdown")
