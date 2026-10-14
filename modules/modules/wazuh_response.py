"""
Wazuh Active Response Integration
Invia comandi AR agli agenti Wazuh remoti (192.168.1.52)
"""
import requests
import json
from typing import Optional, Dict, Any

WAZUH_API_URL = "https://192.168.1.52:55000"
WAZUH_USER = "wazuh"
WAZUH_PASS = "wazuh"

_token_cache = {"token": None, "expiry": 0}

def _get_token() -> str:
    """Ottieni JWT token (con cache)"""
    import time
    now = time.time()
    if _token_cache["token"] and _token_cache["expiry"] > now:
        return _token_cache["token"]
    
    resp = requests.post(
        f"{WAZUH_API_URL}/security/user/authenticate",
        auth=(WAZUH_USER, WAZUH_PASS),
        verify=False,
        timeout=10
    )
    resp.raise_for_status()
    token = resp.json()["data"]["token"]
    _token_cache["token"] = token
    _token_cache["expiry"] = now + 900  # 15 min
    return token

def send_active_response(
    agent_id: str,
    command: str,
    arguments: Optional[list] = None,
    alert: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Invia comando Active Response a un agente Wazuh
    
    Args:
        agent_id: ID agente (es. "001", "003")
        command: Nome comando AR (es. "firewall-drop", "restart-wazuh")
        arguments: Lista argomenti opzionali
        alert: Alert data (srcip, dstuser, rule)
    
    Returns:
        Response JSON da Wazuh API
    """
    token = _get_token()
    
    payload = {
        "command": command,
        "arguments": arguments or []
    }
    if alert:
        payload["alert"] = alert
    
        print(f"[DEBUG-WAZUH] Payload completo: {json.dumps(payload, indent=2)}")
    resp = requests.put(
        f"{WAZUH_API_URL}/active-response",
        params={"agents_list": agent_id},
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json"
        },
        json=payload,
        verify=False,
        timeout=10
    )
    resp.raise_for_status()
    return resp.json()

def block_ip(agent_id: str, srcip: str, duration: int = 3600) -> Dict[str, Any]:
    """Blocca IP via firewall-drop"""
    alert = {
        "data": {"srcip": srcip, "dstuser": "root"},
        "rule": {"id": "5710", "groups": ["sshd"]}
    }
    return send_active_response(
        agent_id=agent_id,
        command="!firewall-drop",
        arguments=["-", "-", "-"],
        alert=alert
    )

def list_agents() -> list:
    """Lista agenti Wazuh attivi"""
    token = _get_token()
    resp = requests.get(
        f"{WAZUH_API_URL}/agents",
        headers={"Authorization": f"Bearer {token}"},
        params={"limit": 50, "select": "id,name,ip,status"},
        verify=False,
        timeout=10
    )
    resp.raise_for_status()
    return resp.json()["data"]["affected_items"]

# Test rapido
if __name__ == "__main__":
    print("Testing Wazuh AR integration...")
    try:
        agents = list_agents()
        print(f"✅ {len(agents)} agenti trovati")
        for a in agents:
            print(f"  ID {a['id']}: {a['name']} ({a['ip']})")
    except Exception as e:
        print(f"❌ Errore: {e}")
