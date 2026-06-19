# modules/wazuh_api.py
import requests
import urllib3
import logging
from modules.secret_loader import get_wazuh_user, get_wazuh_password

# Disabilita avvisi per certificati self-signed (comuni su Wazuh)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class WazuhAPI:
    """
    Wazuh API Wrapper (v3.0)
    ------------------------
    Interfaccia per interrogare il DB di Syscollector e l'inventario Agenti.
    """
    def __init__(self):
        # Sostituisci con i tuoi dati reali o usa variabili d'ambiente
        self.host = "https://192.168.1.52" # <--- METTI L'IP DEL TUO WAZUH MANAGER
        self.port = 55000
        self.user = get_wazuh_user()
        from modules.secret_loader import get_wazuh_password
        self.password = get_wazuh_password()
        self.base_url = f"{self.host}:{self.port}"
        self.token = None

    def _get_token(self):
        """Autenticazione JWT."""
        try:
            auth_url = f"{self.base_url}/security/user/authenticate"
            r = requests.post(auth_url, auth=(self.user, self.password), verify=False, timeout=10)
            if r.status_code == 200:
                self.token = r.json().get('data', {}).get('token')
                return self.token
            return None
        except Exception as e:
            logging.error(f"Wazuh Auth Error: {e}")
            return None

    def _request(self, endpoint, params=None):
        """Gestore richieste generico con auto-refresh token."""
        if not self.token:
            self._get_token()
        
        headers = {'Authorization': f'Bearer {self.token}'}
        try:
            url = f"{self.base_url}{endpoint}"
            r = requests.get(url, headers=headers, params=params, verify=False, timeout=10)
            
            if r.status_code == 401: # Token scaduto
                self._get_token()
                headers['Authorization'] = f'Bearer {self.token}'
                r = requests.get(url, headers=headers, params=params, verify=False, timeout=10)
                
            return r.json().get('data', {})
        except Exception as e:
            logging.error(f"Wazuh API Request Error [{endpoint}]: {e}")
            return None

    def get_agent_netstats(self, agent_id, query=""):
        """Interroga le connessioni attive (Syscollector)."""
        endpoint = f"/syscollector/{agent_id}/netstat"
        params = {'search': query} if query else {}
        return self._request(endpoint, params)

    def get_agent_processes(self, agent_id, query=""):
        """Interroga i processi attivi (Syscollector)."""
        endpoint = f"/syscollector/{agent_id}/processes"
        params = {'search': query} if query else {}
        return self._request(endpoint, params)
