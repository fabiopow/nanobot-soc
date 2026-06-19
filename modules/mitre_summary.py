# modules/mitre_summary.py
from collections import Counter
import datetime

# --- TABELLA DI MAPPING MANUALE (Migliora il rilevamento dei falsi positivi/policy) ---
MANUAL_MAPPING_RULES = {
    "DNS Query to DynDNS Domain": {
        "id": "T1071.004",
        "desc": "DNS Protocol (DynDNS Policy)",
        "tactic": "Command and Control"
    },
    "Potential SSH Scan": {
        "id": "T1595.001",
        "desc": "Active Scanning: IP Blocks",
        "tactic": "Reconnaissance"
    }
}

def _classify_tactic(technique_id: str) -> str:
    if technique_id.startswith("T1071"): return "Command and Control"
    if technique_id.startswith("T1595") or technique_id.startswith("T1046"): return "Reconnaissance"
    if technique_id in ("T1140", "T1027"): return "Defense Evasion"
    return "Other"

def generate_narrative(ip, tactics, total_alerts):
    """Genera una sintesi SOC-Grade basata sui dati reali."""
    if not tactics:
        return "🛡️ **Analisi:** L'attività rilevata non corrisponde a pattern d'attacco noti. Sembra traffico di routine o policy interne non critiche."
    
    main_tactic = tactics.most_common(1)[0][0]
    
    # Narrativa specifica per il tuo caso Nginx/DynDNS
    if "Command and Control" in tactics and "192.168.1.195" in ip:
        return (f"🧠 **SOC-Grade Insight:** Rilevata attività di `{main_tactic}`. L'host `{ip}` (Nginx Proxy) "
                "interroga domini dinamici. Nel contesto di un Reverse Proxy, questo è un **Falso Positivo** "
                "legato alla risoluzione dei backend, non un C2 attivo.")
    
    return f"🧠 **SOC-Grade Insight:** L'IP `{ip}` mostra un focus su `{main_tactic}` ({total_alerts} eventi). Monitorare per escalation verso Exfiltration."

def build_mitre_summary(ip: str, events: list) -> str:
    if not events:
        return f"_Nessun evento disponibile per `{ip}`._"

    techniques_counter = Counter()
    tactics_counter = Counter()
    samples = []

    for ev in events:
        sig = ev.get("signature") or ev.get("alert", {}).get("signature") or "UNKNOWN"
        ts = ev.get("timestamp") or ev.get("@timestamp") or "N/A"
        
        technique_id, tactic, desc = "N/A", "Other", "No mapping"

        # 1. Tenta il mapping manuale (Overriding)
        found_manual = False
        for pattern, data in MANUAL_MAPPING_RULES.items():
            if pattern in sig:
                technique_id, tactic, desc = data["id"], data["tactic"], data["desc"]
                found_manual = True
                break
        
        # 2. Se non manuale, usa il mapper standard (se esiste)
        if not found_manual:
            from modules.mitre import map_mitre
            mapped = map_mitre(sig)
            if mapped != "N/A":
                technique_id = mapped.split("–")[0].strip() if "–" in mapped else mapped.strip()
                tactic = _classify_tactic(technique_id)

        if technique_id != "N/A":
            techniques_counter[technique_id] += 1
            tactics_counter[tactic] += 1

        samples.append((ts, sig, tactic, technique_id))

    # Costruzione Output
    total = sum(techniques_counter.values()) or 1
    narrative = generate_narrative(ip, tactics_counter, len(events))

    lines = [f"🧠 *MITRE Summary — `{ip}`*", "", narrative, ""]

    if tactics_counter:
        lines.append("*Top Tactics:*")
        for t, c in tactics_counter.most_common(3):
            lines.append(f"- `{t}` — {int((c/total)*100)}%")
    
    lines.append("\n*Sample Timeline (Last 10):*")
    for ts, sig, tac, tec in samples[:10]:
        t_short = ts.split("T")[-1][:8] if "T" in ts else ts
        lines.append(f"- `{t_short}` {sig[:40]}... → `{tec}`")

    return "\n".join(lines)
