import json
import os
import requests
from requests.auth import HTTPBasicAuth
import urllib3

# Disabilita avvisi SSL per l'IP interno
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def wazuh_request(method, path, params=None):
    from modules.secret_loader import get_wazuh_user, get_wazuh_password
    user = get_wazuh_user()
    password = get_wazuh_password()
    base_url = "https://192.168.1.52:55000"

    try:
        # 1. Ottenimento Token
        auth_res = requests.post(
            f"{base_url}/security/user/authenticate",
            auth=HTTPBasicAuth(user, password),
            verify=False,
            timeout=10
        )

        if auth_res.status_code != 200:
            print(f"[DEBUG] Wazuh Auth Fallita: {auth_res.status_code} - {auth_res.text}")
            return {"data": {"affected_items": []}}

        token = auth_res.json().get("data", {}).get("token")
        if not token:
            print("[DEBUG] Wazuh Auth: Nessun token ricevuto")
            return {"data": {"affected_items": []}}

        # 2. Chiamata effettiva
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        full_url = f"{base_url}{path}"
        
        print(f"[DEBUG] Invio {method} a: {full_url}")
        print(f"[DEBUG] Params: {params}")

        r = requests.request(
            method,
            full_url,
            params=params,
            headers=headers,
            verify=False,
            timeout=15
        )

        if r.status_code == 200:
            return r.json()
        else:
            # Qui vedremo il motivo del 400
            print(f"[DEBUG] API Error {r.status_code} su {path}")
            print(f"[DEBUG] Response Text: {r.text}")
            return {"data": {"affected_items": []}}

    except Exception as e:
        print(f"[DEBUG] Eccezione Critica: {e}")
        return {"data": {"affected_items": []}}

def get_agent_for_ip(ip):
    """
    Versione Debugged: Gestisce IP 'any', fallback su Hostname e ASSET_MAP.
    Ora solleva log chiari in caso di fallimento.
    """
    path = "/agents?select=id,name,status,ip,os.name&limit=500"

    try:
        from modules.hunt.hunt_radar import ASSET_MAP
    except ImportError:
        ASSET_MAP = {}
        print("[DEBUG] ASSET_MAP non disponibile, procedo solo con ricerca IP.")

    try:
        # Chiamata al modulo di trasporto
        res = wazuh_get(path)
        
        if not res:
            print(f"[DEBUG] Errore: wazuh_get ha restituito None per IP {ip}")
            return None
            
        if "data" not in res:
            print(f"[DEBUG] Errore: Risposta Wazuh malformata o vuota per IP {ip}. Risposta: {res}")
            return None

        items = res["data"].get("affected_items", [])
        print(f"[DEBUG] Ricevuti {len(items)} agenti da Wazuh.")
        
        target_hostname = ASSET_MAP.get(ip, "").lower()

        for agent in items:
            a_ip = agent.get("ip", "").lower()
            a_name = agent.get("name", "").lower()

            # Logica di matching (Loggata solo se trovi un match parziale per capire cosa succede)
            if a_ip == ip.lower() or a_name == ip.lower() or (target_hostname and a_name == target_hostname):
                os_data = agent.get("os", {})
                os_name = os_data.get("name", "Unknown OS") if isinstance(os_data, dict) else str(os_data)

                print(f"[DEBUG] Match trovato! Agente: {agent.get('name')} (ID: {agent.get('id')})")
                return {
                    "id": agent.get("id"),
                    "name": agent.get("name"),
                    "status": agent.get("status"),
                    "os": os_name
                }
        
        print(f"[DEBUG] Nessun agente trovato per {ip} negli item restituiti.")
        return None

    except Exception as e:
        print(f"[DEBUG] ERRORE CRITICO in get_agent_for_ip: {str(e)}")
        return None

def wazuh_get(path, params=None):
    return wazuh_request("GET", path, params)

def get_alerts_for_ip(ip):
    """
    Recupera gli alert di sicurezza tramite l'endpoint corretto /security/events.
    """
    # Filtriamo per l'IP sorgente usando la sintassi corretta per Wazuh API
    query = f"data.srcip={ip}"
    
    # Usiamo /security/events che è l'endpoint standard per le versioni recenti
    res = wazuh_request("GET", f"/security/events?q={query}&limit=10&sort=-timestamp")

    if res and "data" in res:
        # Wazuh restituisce i risultati in 'affected_items'
        return res["data"].get("affected_items", [])
    
    return []

def wazuh_status():
    """
    Verifica se l'API Wazuh è raggiungibile e autenticabile.
    """
    try:
        from modules.secret_loader import get_wazuh_user, get_wazuh_password
        user = get_wazuh_user()
        password = get_wazuh_password()
        base_url = "https://192.168.1.52:55000"
        
        auth_res = requests.post(
            f"{base_url}/security/user/authenticate",
            auth=HTTPBasicAuth(user, password),
            verify=False,
            timeout=5
        )
        return auth_res.status_code == 200
    except Exception:
        return False
