"""
RASP (Runtime Application Self-Protection) Engine
Integra Falco events con Wazuh Active Response e Telegram notifications
"""
import json
import time
import requests
import threading
from typing import Dict, Any, Optional
from datetime import datetime

# Import Wazuh AR module
# Wazuh AR rimosso: il response ora usa CrowdSec (ban_ip)
# Wazuh rimane attivo come detection engine (agent + regole)
WAZUH_AVAILABLE = False  # Non più usato per response
print("⚠️  Wazuh module non disponibile")



# ============================================================
# HELPER FUNCTIONS (Severity, MITRE, Duration)
# ============================================================
def _get_duration_from_severity(severity: str) -> int:
    """Calcola durata ban dinamica basata su severity."""
    mapping = {
        "low": 3600,        # 1h
        "medium": 14400,    # 4h
        "high": 43200,      # 12h
        "critical": 86400   # 24h
    }
    return mapping.get(severity, 3600)


def _get_mitre_from_rule(rule_name: str) -> dict:
    """Estrae MITRE mapping dal nome della regola."""
    if rule_name in MITRE_MAPPINGS:
        return MITRE_MAPPINGS[rule_name]
    return {"technique": "T1049", "tactic": "Discovery", "url": ""}


def _build_event_hash(src_ip: str, rule_name: str, container: str) -> str:
    """Costruisce hash evento per dedup avanzato."""
    import hashlib
    raw = f"{src_ip}|{rule_name}|{container}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


# ============================================================
# CONFIGURAZIONE
# ============================================================
RASP_CONFIG = {
    "enabled": True,
    "auto_block": False,  # Richiede approvazione manuale via Telegram
    "block_duration": 3600,  # 1 ora
    "severity_threshold": "high",  # Solo alert high/critical
    "telegram_chat_id": "",  # Da configurare
}

# Cache eventi (deduplicazione)
_event_cache = {}
_CACHE_TTL = 3600  # 1 ora (dedup avanzato)

# Rate-limit webhook (protezione flood)
_rate_window = []  # timestamp eventi ricevuti
_RATE_LIMIT_MAX = 60  # max eventi per finestra
_RATE_LIMIT_WINDOW = 60  # finestra in secondi

# Storico eventi RASP (ultimi 100)
_rasp_events_log = []
_MAX_LOG_SIZE = 100

def _is_rate_limited() -> bool:
    """Verifica se è stato superato il rate-limit."""
    now = time.time()
    while _rate_window and _rate_window[0] < now - _RATE_LIMIT_WINDOW:
        _rate_window.pop(0)
    if len(_rate_window) >= _RATE_LIMIT_MAX:
        return True
    _rate_window.append(now)
    return False



# ============================================================
# MAPPING MITRE ATT&CK
# ============================================================
MITRE_MAPPINGS = {
    "Terminal shell in container": {
        "technique": "T1610",
        "name": "Escape to Host",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1610/"
    },
    "Read sensitive file": {
        "technique": "T1005",
        "name": "Data from Local System",
        "tactic": "Collection",
        "url": "https://attack.mitre.org/techniques/T1005/"
    },
    "Contact K8S API Server": {
        "technique": "T1078.004",
        "name": "Valid Accounts: Cloud Accounts",
        "tactic": "Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1078/004/"
    },
    "Write below monitored dir": {
        "technique": "T1036",
        "name": "Masquerading",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1036/"
    },
    "Unexpected outbound connection": {
        "technique": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "url": "https://attack.mitre.org/techniques/T1048/"
    }
}

def _get_mitre_info(rule_name: str) -> str:
    """Restituisce info MITRE ATT&CK per una rule."""
    for pattern, info in MITRE_MAPPINGS.items():
        if pattern in rule_name:
            return f"🎯 **MITRE ATT&CK:** [{info['technique']}]({info['url']}) - {info['name']} ({info['tactic']})"
    return ""

# ============================================================
# RULES ENGINE
# ============================================================
RASP_RULES = [
    {
        "name": "Terminal shell in container",
        "pattern": "Terminal shell in container",
        "action": "notify_and_block",
        "severity": "critical"
    },
    {
        "name": "Read sensitive file",
        "pattern": "Read sensitive file",
        "action": "notify_and_block",
        "severity": "high"
    },
    {
        "name": "Contact K8S API Server",
        "pattern": "Contact K8S API Server",
        "action": "notify",
        "severity": "medium"
    }
]

# ============================================================
# EVENT PROCESSING
# ============================================================
def _is_duplicate(event_key: str) -> bool:
    """Deduplicazione eventi"""
    now = time.time()
    if event_key in _event_cache:
        if now - _event_cache[event_key] < _CACHE_TTL:
            return True
    _event_cache[event_key] = now
    # Cleanup old entries
    cutoff = now - _CACHE_TTL
    for k in [k for k, v in _event_cache.items() if v < cutoff]:
        _event_cache.pop(k, None)
    return False

def process_falco_event(event: Dict[str, Any], telegram_queue=None) -> Optional[Dict[str, Any]]:
    """
    Processa un evento Falco e applica response actions
    
    Args:
        event: Evento Falco in formato JSON
        telegram_queue: Queue per inviare messaggi Telegram
    
    Returns:
        Action result o None
    """
    if not RASP_CONFIG["enabled"]:
        return None
    
    rule_name = event.get("rule", "")
    priority = event.get("priority", "NOTICE")
    output = event.get("output", "")
    fields = event.get("output_fields", {})
    
    # Estrai info chiave
    src_ip = fields.get("fd.cip") or fields.get("fd.sip") or "unknown"
    container = fields.get("k8s.pod.name") or fields.get("container.name") or "unknown"
    proc_name = fields.get("proc.name") or "unknown"
    
    # Deduplicazione
    event_key = f"{rule_name}_{src_ip}_{container}"
    if _is_duplicate(event_key):
        return None
    
    # Match rules
    for rule in RASP_RULES:
        if rule["pattern"] in rule_name:
            # Crea notifica
            msg = f"🚨 **RASP ALERT**\n\n"
            msg += f"🛡️ **Rule:** `{rule_name}`\n"
            msg += f"🚩 **Priority:** `{priority}`\n"
            msg += f"🐳 **Container:** `{container}`\n"
            msg += f"🔧 **Process:** `{proc_name}`\n"
            msg += f"🌐 **Source IP:** `{src_ip}`\n"
            msg += f"📝 **Output:** {output[:200]}\n\n"
            
            # Action
            if rule["action"] == "notify_and_block" and RASP_CONFIG["auto_block"]:
                # Calcola durata dinamica basata su severity
                severity = rule.get("severity", "medium")
                base_duration = _get_duration_from_severity(severity)
                
                # Estrai MITRE mapping
                rule_name_key = rule.get("rule", "unknown")
                mitre_info = _get_mitre_from_rule(rule_name_key)
                mitre_techniques = [mitre_info["technique"]]
                
                msg += f"⚡ **Action:** Blocking IP {src_ip}\n"
                msg += f"   ⏱️  Durata base: {base_duration}s ({severity})\n"
                msg += f"   🎯 MITRE: {mitre_info['technique']} ({mitre_info['tactic']})\n"
                
                try:
                    from modules.ban_manager import ban_ip
                    # ban_ip gestisce automaticamente escalation recidivi
                    # (raddoppia durata per ogni violazione precedente)
                    duration_str = f"{base_duration}s"
                    result = ban_ip(
                        ip=src_ip,
                        reason=f"RASP_auto_block: {rule_name_key}",
                        source="rasp_auto",
                        duration=duration_str,
                        mitre_techniques=mitre_techniques,
                        actor_name="RASP_Engine"
                    )
                    
                    if result.get('active') or result.get('iptables'):
                        msg += f"✅ Block inviato a CrowdSec\n"
                    else:
                        msg += f"⚠️ Block non confermato da CrowdSec\n"
                except Exception as e:
                    msg += f"❌ Errore block: {e}\n"
            else:
                msg += f"⏸️ **Action:** Notification only (auto_block disabled)\n"
            
            # Invia a Telegram
            if telegram_queue and RASP_CONFIG["telegram_chat_id"]:
                telegram_queue.put(msg)
            
            result = {
                "rule": rule_name,
                "action": rule["action"],
                "src_ip": src_ip,
                "container": container,
                "timestamp": datetime.now().isoformat()
            }
            
            # Trigger SOAR playbook automatici
            try:
                soar_actions = trigger_soar_from_rasp(src_ip, rule, rule.get("severity", "medium"))
                if soar_actions:
                    msg += f"\n🤖 **SOAR Actions:** {len(soar_actions)} eseguite\n"
                    for action in soar_actions:
                        if "error" in action:
                            msg += f"   ❌ {action['action']}: {action['error']}\n"
                        else:
                            msg += f"   ✅ {action['action']}\n"
            except Exception as e:
                msg += f"\n⚠️ SOAR error: {str(e)}\n"
            
            # Salva in log storico
            _rasp_events_log.append(result)
            if len(_rasp_events_log) > _MAX_LOG_SIZE:
                _rasp_events_log.pop(0)
            
            return result
    
    return None

# ============================================================
# WEBHOOK SERVER (riceve eventi da Falco)
# ============================================================
def start_webhook_server(port: int = 2803):
    """Avvia webhook server per ricevere eventi Falco"""
    from http.server import HTTPServer, BaseHTTPRequestHandler
    import json
    
    class RASPHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)
            
            try:
                event = json.loads(body.decode('utf-8'))
                print(f"📥 Received Falco event: {event.get('rule', 'unknown')}")
                
                # Processa evento (senza queue Telegram per ora)
                result = process_falco_event(event, telegram_queue=None)
                if result:
                    print(f"✅ Action executed: {result['action']}")
                
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"status": "ok"}')
                
            except Exception as e:
                print(f"❌ Error processing event: {e}")
                self.send_response(500)
                self.end_headers()
        
        def log_message(self, format, *args):
            pass  # Suppress default logging
    
    server = HTTPServer(('0.0.0.0', port), RASPHandler)
    print(f"🚀 RASP webhook server listening on port {port}")
    server.serve_forever()



# ============================================================
# SOAR INTEGRATION (Auto-ban dai playbook)
# ============================================================
def trigger_soar_from_rasp(src_ip: str, rule: dict, severity: str) -> list:
    """Trigger SOAR playbook basato su alert RASP.
    
    Args:
        src_ip: IP sorgente dell'attacco
        rule: Regola RASP che ha triggerato l'alert
        severity: Severity dell'alert (low, medium, high, critical)
    
    Returns:
        Lista di azioni SOAR eseguite
    """
    import yaml
    from pathlib import Path
    
    playbook_dir = Path("playbooks")
    if not playbook_dir.exists():
        return []
    
    executed_actions = []
    
    # Carica tutti i playbook RASP
    for playbook_file in playbook_dir.glob("rasp_*.yml"):
        try:
            with open(playbook_file, 'r') as f:
                playbook = yaml.safe_load(f)
            
            if not playbook.get("enabled", True):
                continue
            
            trigger = playbook.get("trigger", {})
            
            # Verifica condizioni trigger
            if trigger.get("source") != "rasp":
                continue
            
            # Verifica severity minima
            min_severity = trigger.get("min_severity", "low")
            severity_levels = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            if severity_levels.get(severity, 0) < severity_levels.get(min_severity, 0):
                continue
            
            # Verifica MITRE techniques (se specificate)
            required_mitre = trigger.get("mitre_techniques", [])
            if required_mitre:
                rule_mitre = [rule.get("mitre_technique", "")]
                if not any(m in rule_mitre for m in required_mitre):
                    continue
            
            # Verifica esclusione MITRE
            exclude_mitre = trigger.get("exclude_mitre", [])
            if exclude_mitre:
                rule_mitre = rule.get("mitre_technique", "")
                if rule_mitre in exclude_mitre:
                    continue
            
            # Verifica pattern (se specificato)
            pattern = trigger.get("pattern", "")
            if pattern:
                import re
                rule_name = rule.get("name", "")
                if not re.search(pattern, rule_name, re.IGNORECASE):
                    continue
            
            # Esegui azioni del playbook
            actions = playbook.get("actions", [])
            for action in actions:
                action_type = action.get("type")
                params = action.get("params", {})
                
                # Sostituisci {ip} nei parametri
                for key, value in params.items():
                    if isinstance(value, str):
                        params[key] = value.replace("{ip}", src_ip)
                
                # Esegui azione
                try:
                    if action_type == "block_ip":
                        from modules.telegram_playbooks import action_block_ip
                        result = action_block_ip(
                            ip=src_ip,
                            reason=params.get("reason", "SOAR Auto-Ban"),
                            duration=params.get("duration", "24h")
                        )
                        executed_actions.append({
                            "playbook": playbook["id"],
                            "action": "block_ip",
                            "result": result
                        })
                    
                    elif action_type == "send_telegram_alert":
                        from modules.telegram_playbooks import action_send_telegram_alert
                        result = action_send_telegram_alert(
                            message=params.get("message", f"RASP Alert: IP {src_ip}")
                        )
                        executed_actions.append({
                            "playbook": playbook["id"],
                            "action": "send_telegram_alert",
                            "result": result
                        })
                    
                    elif action_type == "tag_actor_high_priority":
                        from modules.telegram_playbooks import action_tag_actor_high_priority
                        result = action_tag_actor_high_priority(
                            actor_name=params.get("actor_name", "Unknown_Actor")
                        )
                        executed_actions.append({
                            "playbook": playbook["id"],
                            "action": "tag_actor",
                            "result": result
                        })
                
                except Exception as e:
                    executed_actions.append({
                        "playbook": playbook["id"],
                        "action": action_type,
                        "error": str(e)
                    })
        
        except Exception as e:
            continue
    
    return executed_actions


# ============================================================
# TELEGRAM COMMANDS
# ============================================================
def rasp_status() -> str:
    """Status RASP engine"""
    status = "🤖 **RASP Engine Status**\n\n"
    status += f"🟢 **Enabled:** {RASP_CONFIG['enabled']}\n"
    status += f"🔒 **Auto-block:** {RASP_CONFIG['auto_block']}\n"
    status += f"⏱️ **Block duration:** {RASP_CONFIG['block_duration']}s\n"
    status += f"🚨 **Severity threshold:** {RASP_CONFIG['severity_threshold']}\n"
    status += f"📊 **Cached events:** {len(_event_cache)}\n"
    status += f"🔌 **Response Engine:** CrowdSec (REST API) ✅\n"
    return status

def rasp_rules() -> str:
    """Lista rules attive"""
    msg = "📜 **RASP Rules Attive**\n\n"
    for i, rule in enumerate(RASP_RULES, 1):
        msg += f"{i}. **{rule['name']}**\n"
        msg += f"   • Pattern: `{rule['pattern']}`\n"
        msg += f"   • Action: `{rule['action']}`\n"
        msg += f"   • Severity: `{rule['severity']}`\n\n"
    return msg

# Test rapido
if __name__ == "__main__":
    print("Testing RASP Engine...")
    print(rasp_status())
    print(rasp_rules())





def rasp_log(limit: int = 50) -> str:
    """Restituisce ultimi N eventi RASP processati."""
    if not _rasp_events_log:
        return "📭 **RASP Log:** Nessun evento registrato ancora."
    
    events = _rasp_events_log[-limit:] if len(_rasp_events_log) > limit else _rasp_events_log
    events = list(reversed(events))  # più recenti prima
    
    msg = f"📜 **RASP Log** (ultimi {len(events)} eventi)\n\n"
    
    for i, evt in enumerate(events, 1):
        ts = evt.get('timestamp', '?')
        if len(ts) > 19:
            ts = ts[:19].replace('T', ' ')
        rule = evt.get('rule', '?')
        action = evt.get('action', '?')
        src_ip = evt.get('src_ip', '?')
        container = evt.get('container', '?')[:30]
        
        emoji = "🚨" if "block" in action else "📢"
        msg += f"{i}. {emoji} `{rule}`\n"
        msg += f"   🐳 `{container}` | 🌐 `{src_ip}`\n"
        msg += f"   ⚡ `{action}` | 🕐 {ts}\n\n"
    
    msg += f"📊 **Totale in buffer:** {len(_rasp_events_log)}/{_MAX_LOG_SIZE}"
    return msg



def rasp_block(src_ip: str, duration: int = 3600, agent_id: str = "001") -> str:
    """Blocca manualmente IP via CrowdSec (riutilizza ban_ip)."""
    # Aggiungo al log come evento manuale
    manual_event = {
        "rule": "MANUAL_BLOCK",
        "action": "manual_block",
        "src_ip": src_ip,
        "container": "manual-trigger",
        "timestamp": datetime.now().isoformat()
    }
    _rasp_events_log.append(manual_event)
    if len(_rasp_events_log) > _MAX_LOG_SIZE:
        _rasp_events_log.pop(0)

    # Uso ban_ip che già funziona (CrowdSec)
    from modules.ban_manager import ban_ip
    duration_str = f"{duration}s" if duration < 3600 else f"{duration//3600}h"
    
    try:
        result = ban_ip(
            ip=src_ip,
            reason="RASP_manual_block",
            source="rasp_manual",
            duration=duration_str
        )
        
        if result.get('active') or result.get('iptables'):
            msg = f"🔒 **IP Bloccato via CrowdSec**\n\n"
            msg += f"🌐 **IP:** `{src_ip}`\n"
            msg += f"⏱️ **Durata:** {duration}s ({duration//3600}h)\n"
            msg += f"✅ **Stato:** Attivo\n\n"
            msg += f"📜 Evento salvato in `/rasp_log`"
            return msg
        else:
            return f"⚠️ **Block fallito**\n\n🌐 IP: `{src_ip}`\n❌ CrowdSec non ha eseguito il ban"
    except Exception as e:
        return f"❌ **Errore block:** {e}"

def rasp_test() -> str:
    """Genera evento simulato per test end-to-end."""
    import socket
    import json
    
    test_event = {
        "rule": "Terminal shell in container",
        "priority": "WARNING",
        "output": f"Test event generated at {datetime.now().strftime('%H:%M:%S')}",
        "output_fields": {
            "container.name": "test-rasp-simulation",
            "proc.name": "/bin/bash",
            "k8s.pod.name": "test-pod-xyz",
            "fd.cip": "192.168.1.200"
        }
    }
    
    try:
        # Invia al webhook locale
        import requests
        resp = requests.post(
            "http://localhost:2803",
            json=test_event,
            timeout=5
        )
        
        if resp.status_code == 200:
            # Processa anche localmente per feedback immediato
            result = process_falco_event(test_event, telegram_queue=None)
            
            msg = "🧪 **RASP Test Eseguito**\n\n"
            msg += "📡 **Evento inviato:** `Terminal shell in container`\n"
            msg += "🐳 **Container:** `test-rasp-simulation`\n"
            msg += "🌐 **Source IP:** `192.168.1.200`\n"
            msg += f"✅ **Webhook response:** HTTP {resp.status_code}\n\n"
            
            if result:
                msg += f"⚡ **Action eseguita:** `{result.get('action')}`\n"
                msg += f"🔒 **IP bloccato:** `{result.get('src_ip')}`\n"
            else:
                msg += "ℹ️ **Nota:** evento duplicato o sotto threshold\n"
            
            return msg
        else:
            return f"❌ Errore webhook: HTTP {resp.status_code}"
    
    except requests.exceptions.ConnectionError:
        return "❌ Webhook RASP non raggiungibile (porta 2803)"
    except Exception as e:
        return f"❌ Errore test: {e}"

# ============================================================
# MAIN (avvia webhook server quando eseguito come script)
# ============================================================
if __name__ == "__main__":
    print("🚀 Avvio RASP Engine webhook server...")
    start_webhook_server(port=2803)


def rasp_history(limit: int = 100) -> str:
    """Mostra gli ultimi ban/unban generati dal RASP Engine."""
    try:
        import sqlite3
        from modules.persistence_mgr import DB_PATH
        
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Query ultimi N ban (tutti, ordinati per timestamp)
        cursor.execute("""
            SELECT timestamp, ip, reason, status, actor_name
            FROM bans
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,))
        rows = cursor.fetchall()
        conn.close()
        
        if not rows:
            return "📜 **Nessun ban presente nel database RASP.**"
        
        msg = f"📜 **RASP History — Ultimi {len(rows)} eventi**\n\n"
        
        # Conta per status
        active = sum(1 for r in rows if r['status'] == 'ACTIVE')
        unbanned = sum(1 for r in rows if r['status'] in ['UNBANNED', 'EXPIRED'])
        
        msg += f"📊 **Riepilogo:** {active} attivi, {unbanned} rimossi\n\n"
        msg += "--- --- --- --- --- ---\n"
        
        for r in rows[:limit]:
            ts = r['timestamp'][:19].replace('T', ' ') if r['timestamp'] else 'N/A'
            ip = r['ip']
            reason = (r['reason'] or 'N/A')[:40]
            status = r['status']
            emoji = "🔒" if status == 'ACTIVE' else "🔓"
            
            msg += f"{emoji} `{ts}`\n"
            msg += f"   🌐 `{ip}` | {reason}\n"
            msg += f"   Stato: {status}\n\n"
        
        return msg
    except Exception as e:
        return f"❌ **Errore rasp_history:** {e}"


def rasp_stats() -> str:
    """Statistiche aggregate del RASP Engine."""
    try:
        import sqlite3
        from datetime import datetime, timedelta
        from modules.persistence_mgr import DB_PATH
        
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # 1. Totale ban per status
        cursor.execute("SELECT status, COUNT(*) FROM bans GROUP BY status")
        status_counts = dict(cursor.fetchall())
        
        # 2. Ban nelle ultime 24h
        yesterday = (datetime.utcnow() - timedelta(hours=24)).isoformat() + "Z"
        cursor.execute("SELECT COUNT(*) FROM bans WHERE timestamp > ?", (yesterday,))
        last_24h = cursor.fetchone()[0]
        
        # 3. Ban negli ultimi 7 giorni
        week_ago = (datetime.utcnow() - timedelta(days=7)).isoformat() + "Z"
        cursor.execute("SELECT COUNT(*) FROM bans WHERE timestamp > ?", (week_ago,))
        last_7d = cursor.fetchone()[0]
        
        # 4. Top IP bloccati (recidivi)
        cursor.execute("""
            SELECT ip, COUNT(*) as count
            FROM bans
            GROUP BY ip
            ORDER BY count DESC
            LIMIT 10
        """)
        top_ips = cursor.fetchall()
        
        # 5. Ban manuali (RASP) vs automatici
        cursor.execute("SELECT COUNT(*) FROM bans WHERE reason LIKE '%RASP%' OR reason LIKE '%manual%'")
        manual_count = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM bans")
        total_count = cursor.fetchone()[0]
        auto_count = total_count - manual_count
        
        conn.close()
        
        # Costruisci messaggio
        msg = "📊 **RASP Engine — Statistiche**\n\n"
        
        msg += "🔢 **Totali**\n"
        msg += f"- Attivi: {status_counts.get('ACTIVE', 0)}\n"
        msg += f"- Rimossi/Scaduti: {status_counts.get('UNBANNED', 0) + status_counts.get('EXPIRED', 0)}\n"
        msg += f"- Totale storico: {total_count}\n\n"
        
        msg += "⏱️ **Periodo**\n"
        msg += f"- Ultime 24h: {last_24h}\n"
        msg += f"- Ultimi 7 giorni: {last_7d}\n\n"
        
        msg += "🤖 **Tipo**\n"
        msg += f"- Ban automatici: {auto_count}\n"
        msg += f"- Ban manuali (RASP): {manual_count}\n\n"
        
        if top_ips:
            msg += "🏆 **Top IP bloccati (recidivi)**\n"
            for ip, count in top_ips:
                msg += f"- `{ip}` → {count} ban\n"
        
        return msg
    except Exception as e:
        return f"❌ **Errore rasp_stats:** {e}"
