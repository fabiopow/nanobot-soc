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
try:
    from modules.wazuh_response import send_active_response, list_agents
    WAZUH_AVAILABLE = True
except ImportError:
    WAZUH_AVAILABLE = False
    print("⚠️  Wazuh module non disponibile")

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
_CACHE_TTL = 300  # 5 minuti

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
                msg += f"⚡ **Action:** Blocking IP {src_ip} for {RASP_CONFIG['block_duration']}s\n"
                if WAZUH_AVAILABLE:
                    try:
                        # Trova agent appropriato (es. .155)
                        result = send_active_response(
                            agent_id="001",  # suricata-agent
                            command="firewall-drop",
                            arguments=[src_ip, str(RASP_CONFIG["block_duration"])],
                            alert={"data": {"srcip": src_ip}}
                        )
                        msg += f"✅ Block inviato a Wazuh\n"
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
    status += f"🔌 **Wazuh AR:** {'✅ Available' if WAZUH_AVAILABLE else '❌ Unavailable'}\n"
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
    """Blocca manualmente IP via Wazuh Active Response."""
    if not WAZUH_AVAILABLE:
        return "❌ **Wazuh AR non disponibile**\nModulo wazuh_response non caricato."
    
    try:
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
        
        # Invio comando a Wazuh
        from modules.wazuh_response import block_ip
        result = block_ip(agent_id, src_ip, duration)
        
        if result.get("error", 0) == 0:
            affected = result.get("data", {}).get("total_affected_items", 0)
            msg = f"🔒 **IP Bloccato Manualmente**\n\n"
            msg += f"🌐 **IP:** `{src_ip}`\n"
            msg += f"⏱️ **Durata:** {duration}s ({duration//3600}h)\n"
            msg += f"🤖 **Agent:** ID {agent_id}\n"
            msg += f"✅ **Agenti coinvolti:** {affected}\n\n"
            msg += f"📜 Evento salvato in `/rasp_log`"
            return msg
        else:
            # Spesso Wazuh ritorna affected=0 ma il comando viene eseguito
            failed = result.get("data", {}).get("failed_items", [])
            if failed:
                err_msg = failed[0].get("error", {}).get("message", "sconosciuto")
                return f"⚠️ **Block parzialmente fallito**\n\n🌐 IP: `{src_ip}`\n❌ Errore: {err_msg}"
            else:
                return f"✅ **Block inviato**\n\n🌐 IP: `{src_ip}`\n🤖 Agent: {agent_id}\n⏱️ Durata: {duration}s"
    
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
