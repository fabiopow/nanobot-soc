import requests
import time
from logger import log_info, log_error, log_warn

class AlertDispatcher:
    def __init__(self, bot_token, chat_id):
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.api_url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        self.update_url = f"https://api.telegram.org/bot{bot_token}/getUpdates"
        self.offset = None

    def send(self, message):
        """Invia un messaggio Telegram con gestione errori SOC-grade."""
        payload = {
            "chat_id": self.chat_id,
            "text": message
        }

        try:
            response = requests.post(self.api_url, json=payload, timeout=5)

            if response.status_code != 200:
                log_error(f"Telegram API error {response.status_code}: {response.text}")
                return False

            log_info("Alert Telegram inviato correttamente.")
            return True

        except requests.exceptions.Timeout:
            log_warn("Timeout Telegram: retry tra 2 secondi...")
            time.sleep(2)
            return self._retry(payload)

        except Exception as e:
            log_error(f"Errore nell'invio Telegram: {e}")
            return False

    def poll(self):
        """Restituisce la lista degli update Telegram."""
        try:
            params = {}
            if self.offset:
                params["offset"] = self.offset

            response = requests.get(self.update_url, params=params, timeout=5)
            data = response.json()

            # Estrarre SOLO la lista degli update
            updates = data.get("result", [])

            # Validazione robusta
            if not isinstance(updates, list):
                log_error("[Telegram Poll] Risposta non valida dal server Telegram")
                return []

            # Aggiorna offset
            if updates:
                self.offset = updates[-1]["update_id"] + 1

            return updates

        except Exception as e:
            log_error(f"[Telegram Poll] Errore: {e}")
            return []

    def _retry(self, payload):
        """Retry singolo in caso di timeout."""
        try:
            response = requests.post(self.api_url, json=payload, timeout=5)
            if response.status_code == 200:
                log_info("Retry Telegram riuscito.")
                return True
            else:
                log_error(f"Retry fallito: {response.status_code} {response.text}")
                return False
        except Exception as e:
            log_error(f"Retry Telegram errore: {e}")
            return False
