# /opt/nanobot/modules/falco_engine.py

import subprocess
import json
import logging
import re

logger = logging.getLogger(__name__)
from modules.sysmon_parser import get_sysmon_events, risk_score, mitre_tags
from modules.osquery_handler import run_osquery

# ============================================================
# CONFIGURAZIONE WHITELIST & MITRE
# ============================================================

# Processi fidati per ridurre il rumore (Noise Reduction)
WHITELIST_PROCESSES = ["wazuh-modulesd", "falco", "osqueryd", "systemd", "dockerd"]

FALCO_MITRE_MAP = {
    "Read sensitive file untrusted": ["T1005", "T1087"],
    "Write below etc": ["T1068", "T1548"],
    "Modify binary dirs": ["T1574"],
    "Terminal shell in container": ["T1059"],
    "Unexpected outbound connection": ["T1041"],
    "File below /tmp": ["T1059", "T1105"],
    "Exec in /tmp": ["T1059", "T1204"],
    "Privilege escalation": ["T1068"],
    "User mgmt": ["T1098"],
    "SSH activity": ["T1021"],
    "Suspicious file access": ["T1005"],
}

def map_falco_to_mitre(rule: str, output: str):
    """Ritorna una lista MITRE ATT&CK basata su regola + contenuto."""
    rule_l = rule.lower()
    out_l = output.lower()

    # 1) Match diretto sulla regola
    for key, tags in FALCO_MITRE_MAP.items():
        if key.lower() in rule_l:
            return tags

    # 2) Pattern detection specifica
    if "/tmp" in out_l: return ["T1059", "T1105"]
    if "sudoers" in out_l: return ["T1005", "T1548"]
    if "passwd" in out_l or "shadow" in out_l: return ["T1003"]
    if "ssh" in out_l: return ["T1021"]
    if "write" in out_l and "/etc" in out_l: return ["T1548"]

    return []

# ============================================================
# UTILS - LETTURA LOG KERNEL
# ============================================================

def run_journalctl(limit=50):
    """Legge i log di Falco da /var/log/syslog."""
    try:
        # Leggi da /var/log/syslog e filtra per falco:
        cmd = ["grep", "-a", "-i", "falco:", "/var/log/syslog"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        lines = result.stdout.splitlines()
        
        # Leggi fino a 2000 righe dal log per catturare eventi rari
        lines = lines[-2000:] if len(lines) > 2000 else lines
    except Exception as e:
        return []

    alerts = []
    for line in lines:
        # Estrai il JSON dal log syslog
        # Formato: "2026-07-25T00:04:10.162893+02:00 fabiopow falco: {...}"
        if "falco: {" in line:
            json_start = line.find("{")
            if json_start != -1:
                json_str = line[json_start:]
                try:
                    alerts.append(json.loads(json_str))
                except:
                    continue
    return alerts

# ============================================================
# GESTIONE ALERT & STATISTICHE
# ============================================================

def get_falco_alerts(limit=20, critical_only=False, filter_keyword=None):
    """Ottiene gli alert filtrando quelli in whitelist."""
    # Leggi buffer grande (2000 righe) per catturare eventi rari
    raw_alerts = run_journalctl(limit=2000)

    # Filtro Whitelist preventivo
    alerts = [a for a in raw_alerts if a.get("output_fields", {}).get("proc.name") not in WHITELIST_PROCESSES]

    # Applica limit DOPO il filtro whitelist
    alerts = alerts[-limit:] if len(alerts) > limit else alerts

    if critical_only:
        alerts = [a for a in alerts if a.get("priority", "").lower() in ["emergency", "alert", "critical", "error"]]

    if filter_keyword:
        alerts = [a for a in alerts if filter_keyword.lower() in a.get("rule", "").lower() or filter_keyword.lower() in a.get("output", "").lower()]

    if not alerts:
        return "🛡️ **Falco:** Nessun alert (non whitelisted) trovato."

    out = "📡 **FALCO RUNTIME ALERTS**\n\n"
    for a in alerts[-10:]:
        rule = a.get("rule", "Unknown")
        priority = a.get("priority", "Unknown")
        fields = a.get("output_fields", {})
        
        # Usa cmdline se disponibile, altrimenti fallback su proc.name
        cmdline = fields.get("proc.cmdline") or fields.get("proc.name") or "N/A"
        user = fields.get("user.name") or str(fields.get("user.uid", "N/A"))
        file_accessed = fields.get("fd.name") or "N/A"
        
        tags = ", ".join(a.get("tags", [])[:3])
        
        out += f"🚨 **{rule}** [{priority}]\n"
        out += f"• Comando: `{cmdline}`\n"
        if file_accessed != "N/A":
            out += f"• File: `{file_accessed}`\n"
        out += f"• User: `{user}`\n"
        if tags:
            out += f"• MITRE: `{tags}`\n"
        out += "\n"

    return out

def get_falco_stats():
    """Statistiche sull'attività filtrata."""
    alerts = run_journalctl(limit=500)
    if not alerts:
        return "📊 **Falco Stats:** Nessun dato disponibile."

    total = len(alerts)
    filtered = [a for a in alerts if a.get("output_fields", {}).get("proc.name") not in WHITELIST_PROCESSES]
    crit = len([a for a in filtered if a.get("priority", "").lower() in ["critical", "alert", "emergency", "error"]])
    rules = len(set(a.get("rule", "") for a in filtered))

    return (
        "📊 **FALCO KERNEL STATS**\n\n"
        f"• Eventi Raw: **{total}**\n"
        f"• Alert Reali (No Whitelist): **{len(filtered)}**\n"
        f"• Alert Critici: **{crit}**\n"
        f"• Regole uniche: **{rules}**\n"
        "• Driver: **Modern BPF (eBPF)**"
    )

# ============================================================
# CORRELAZIONE XDR (FALCO + SYSMON + OSQUERY)
# ============================================================
def correlate_falco_xdr():
    """Correlazione XDR: Falco + Sysmon + Osquery + Suricata + OSINT."""
    from modules.network_engine import network_correlate_ip
    
    alerts = run_journalctl(limit=30)
    if not alerts:
        return "🛡️ **XDR:** Nessun alert Falco recente per la correlazione."

    # Dedup per regola
    unique_alerts = {}
    for a in alerts:
        unique_alerts[a.get("rule")] = a

    sysmon_events = get_sysmon_events(limit=50)
    out = "🔴 **FALCO XDR CORRELATION**\n\n"

    for rule, a in unique_alerts.items():
        output = a.get("output", "")
        fields = a.get("output_fields", {})

        # Estrazione processo
        proc_name = fields.get("proc.name") or fields.get("proc.exepath")
        if not proc_name:
            match = re.search(r"process=([^\s]+)", output)
            if match:
                proc_name = match.group(1)

        # MITRE mapping
        mitre = map_falco_to_mitre(rule, output)
        mitre_str = ", ".join(mitre) if mitre else "N/A"

        out += f"🚨 **Falco:** `{rule}`\n"
        out += f"👤 Processo: `{proc_name if proc_name else 'N/A'}`\n"
        out += f"📌 MITRE: `{mitre_str}`\n"

        # ============================================================
        # 🟦 SYSMON CORRELATION
        # ============================================================
        correlated = []
        if proc_name:
            for e in sysmon_events:
                sys_img = e.get("Image", "")
                if sys_img and proc_name.lower() in sys_img.lower():
                    correlated.append(e)

        if correlated:
            out += "🧩 **Sysmon:** match trovato\n"
            for e in correlated[:3]:
                score = risk_score(e)
                tags = mitre_tags(e)
                tag_str = f" | MITRE: {', '.join(tags)}" if tags else ""
                out += f"• `{e.get('Image')}` (Risk: {score}{tag_str})\n"
        else:
            out += "🧩 Sysmon: Nessuna correlazione diretta.\n"

        # ============================================================
        # 🟦 NETWORK XDR CORRELATION (Suricata + OSINT)
        # ============================================================
        remote_ip = fields.get("fd.rip")
        if remote_ip and remote_ip != "0.0.0.0":
            # Se abbiamo un IP, usiamo la correlazione IP specifica
            net = network_correlate_ip(remote_ip)
        else:
            # Fallback: usiamo il nome processo per cercare attività di rete
            net = network_correlate_ip(proc_name) if proc_name else "🧩 Network: Nessun contesto IP/Processo."
            
        out += f"\n{net}\n"

        # ============================================================
        # 🟦 OSQUERY CORRELATION (/tmp, shadow, passwd)
        # ============================================================
        if any(x in output.lower() for x in ["/tmp", "sudoers", "shadow", "passwd"]):
            oq = run_osquery("SELECT name, pid, path FROM processes WHERE path LIKE '/tmp/%'")
            if "Nessun risultato" not in oq:
                out += "\n🧩 **Osquery:** Processo sospetto in /tmp rilevato.\n"
                out += oq + "\n"

        out += "────────────────────\n"

    return out[:4000]

def falco_watch(keyword):
    return get_falco_alerts(limit=50, filter_keyword=keyword)

def get_falco_rules():
    """Legge le regole Falco dai file YAML montati localmente."""
    import yaml
    import os
    
    all_rules = set()
    
    # Percorsi da controllare (montati via docker-compose)
    paths_to_check = [
        "/etc/falco/falco_rules.yaml",
        "/etc/falco/rules.d/" 
    ]
    
    for path in paths_to_check:
        if not os.path.exists(path):
            continue
            
        try:
            if os.path.isdir(path):
                # Scorri tutti i .yaml nella cartella rules.d
                for filename in os.listdir(path):
                    if filename.endswith('.yaml'):
                        full_path = os.path.join(path, filename)
                        with open(full_path, 'r') as f_yaml:
                            data = yaml.safe_load(f_yaml)
                            _extract_rules_from_data(data, all_rules)
            else:
                # Leggi il singolo file principale
                with open(path, 'r') as f_yaml:
                    data = yaml.safe_load(f_yaml)
                    _extract_rules_from_data(data, all_rules)
                    
        except Exception as e:
            logger.warning(f"[Falco] Errore lettura {path}: {e}")

    if not all_rules:
        return "🚫 Nessuna regola trovata nei file YAML montati."

    sorted_rules = sorted(list(all_rules))
    display_limit = 50
    shown = sorted_rules[:display_limit]
    
    header = f"📘 **FALCO RULES CARICATE ({len(sorted_rules)} totali)**\n\n"
    body = "\n".join([f"• `{r}`" for r in shown])
    
    footer = ""
    if len(sorted_rules) > display_limit:
        footer = f"\n... e altre {len(sorted_rules) - display_limit} regole non mostrate."
        
    return header + body + footer

def _extract_rules_from_data(data, rule_set):
    """Helper per estrarre nomi di regole da strutture YAML miste (list/dict)."""
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                if 'rule' in item and item['rule']:
                    rule_set.add(str(item['rule']))
    elif isinstance(data, dict):
        # Caso raro: dizionario radice con chiave 'rules'
        if 'rules' in data and isinstance(data['rules'], list):
            _extract_rules_from_data(data['rules'], rule_set)
def falco_help():
    return (
        "🛡️ **FALCO RUNTIME SECURITY — HELP CENTER**\n\n"
        "Falco monitora il kernel Linux in tempo reale tramite eBPF.\n"
        "Questi comandi ti permettono di interrogare, filtrare e correlare gli eventi.\n"
        "────────────────────────────\n\n"

        "📡 **/falco_alerts**\n"
        "Mostra gli ultimi alert Falco (default: 20)\n"
        "Esempi:\n"
        "• `/falco_alerts`\n"
        "• `/falco_alerts limit=100`\n"
        "• `/falco_alerts filter=/tmp`\n"
        "• `/falco_alerts limit=200 filter=shadow`\n\n"

        "────────────────────────────\n"
        "🚨 **/falco_critical**\n"
        "Mostra solo gli alert ad alta priorità.\n\n"

        "────────────────────────────\n"
        "🔍 **/falco_watch <keyword>**\n"
        "Filtra gli alert per parola chiave.\n"
        "Esempi:\n"
        "• `/falco_watch shadow`\n"
        "• `/falco_watch sudoers`\n"
        "• `/falco_watch exec`\n\n"

        "────────────────────────────\n"
        "📘 **/falco_rules**\n"
        "Mostra le regole Falco attive rilevate nei log recenti.\n\n"

        "────────────────────────────\n"
        "📊 **/falco_stats**\n"
        "Statistiche del motore Falco:\n"
        "• Eventi processati\n"
        "• Alert critici\n"
        "• Regole attivate\n"
        "• Stato driver eBPF\n\n"

        "────────────────────────────\n"
        "🔴 **/falco_correlate**\n"
        "Correlazione XDR completa:\n"
        "• Falco (kernel)\n"
        "• Sysmon (processi)\n"
        "• Suricata (network)\n"
        "• OSINT/ASN (profilazione IP)\n"
        "• Osquery (/tmp, payload)\n"
        "• MITRE ATT&CK\n\n"

        "Esempio:\n"
        "🚨 Falco: Read sensitive file untrusted\n"
        "👤 Processo: cat (Parent: bash)\n"
        "📌 MITRE: T1005, T1087\n"
        "🧩 Sysmon: match trovato\n"
        "🌐 Network: outbound TLS verso IP sospetto\n\n"

        "────────────────────────────\n"
        "🌐 **NETWORK XDR (Suricata + OSINT)**\n"
        "Il bot analizza i flussi di rete recenti per identificare:\n"
        "• Connessioni outbound dopo un alert Falco\n"
        "• DNS Tunneling\n"
        "• TLS esfiltration\n"
        "• HTTP POST sospetti\n"
        "• Contatti verso VPS / Cloud / TOR\n"
        "• ASN e organizzazione dell'IP remoto\n\n"
        "Esempio output:\n"
        "• 2026-05-12T21:30:01 → 185.244.25.11:443 (tls)\n"
        "  Vol: 18240 bytes\n"
        "  ASN: AS9009 | Org: M247 Ltd (VPS)\n\n"

        "────────────────────────────\n"
        "📌 **MITRE Mapping**\n"
        "Il bot assegna automaticamente le tecniche MITRE ATT&CK in base a:\n"
        "• Nome regola Falco\n"
        "• Path coinvolti (/etc/shadow, /tmp, /etc/passwd…)\n"
        "• Tipo di evento (openat, execve, write…)\n"
        "• Pattern di rete (TLS, DNS, HTTP)\n\n"

        "Esempi:\n"
        "• Accesso a /etc/shadow → T1003 Credential Access\n"
        "• Exec in /tmp → T1059 Command Execution\n"
        "• Scrittura in /etc → T1548 Privilege Escalation\n"
        "• TLS verso VPS dopo alert → T1041 Exfiltration\n\n"

        "────────────────────────────\n"
        "ℹ️ **Note operative**\n"
        "• Falco monitora il kernel, non i log applicativi.\n"
        "• `/falco_correlate` è pensato per Incident Response.\n"
        "• `/falco_watch` è ideale per Threat Hunting.\n"
        "• Network XDR chiude la Kill Chain.\n\n"

        "────────────────────────────\n"
        "🛠️ Suggerimento:\n"
        "Dopo un alert su `/etc/shadow`, usa `/falco_correlate` per verificare se c'è stata esfiltrazione.\n"
    )
