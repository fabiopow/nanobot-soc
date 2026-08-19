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
            
            return {
                "rule": rule_name,
                "action": rule["action"],
                "src_ip": src_ip,
                "timestamp": datetime.now().isoformat()
            }
    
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

# ============================================================
# MAIN (avvia webhook server quando eseguito come script)
# ============================================================
if __name__ == "__main__":
    print("🚀 Avvio RASP Engine webhook server...")
    start_webhook_server(port=2803)
