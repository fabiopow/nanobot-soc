#!/usr/bin/env python3
"""
Centralized Secret Loader for Nanobot SOC
Legge tutte le credenziali da /opt/nanobot/config/secrets.env
Cache in memoria per performance.
"""

import os
import json
import threading

SECRETS_PATH = "/opt/nanobot/config/secrets.env"
API_KEYS_PATH = "/opt/nanobot/config/api_keys.json"
_cache = {}
_cache_lock = threading.Lock()
_loaded = False


def _load_secrets_file():
    """Carica il file secrets.env in cache, con fallback su api_keys.json."""
    global _loaded
    secrets = {}
    
    # 1. Carica da secrets.env (formato KEY=VALUE)
    if os.path.exists(SECRETS_PATH):
        try:
            with open(SECRETS_PATH, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    if '=' in line:
                        key, value = line.split('=', 1)
                        secrets[key.strip()] = value.strip().strip('"\'')
        except Exception as e:
            print(f"[SECRET_LOADER] Errore lettura secrets.env: {e}")
    
    # 2. Fallback: carica da api_keys.json (formato JSON)
    if os.path.exists(API_KEYS_PATH):
        try:
            with open(API_KEYS_PATH, 'r') as f:
                api_keys = json.load(f)
                # Converti chiavi lowercase in UPPERCASE per compatibilità
                for key, value in api_keys.items():
                    upper_key = key.upper()
                    # Non sovrascrivere se già presente in secrets.env
                    if upper_key not in secrets:
                        secrets[upper_key] = value
        except Exception as e:
            print(f"[SECRET_LOADER] Errore lettura api_keys.json: {e}")
    
    return secrets


def get_secret(key, default=None):
    """
    Recupera un segreto dalla cache.
    Se la cache non è caricata, la carica la prima volta.
    Thread-safe.
    """
    global _loaded, _cache
    with _cache_lock:
        if not _loaded:
            _cache = _load_secrets_file()
            _loaded = True
    return _cache.get(key, default)


def get_telegram_token():
    """Token bot Telegram."""
    return get_secret("TELEGRAM_BOT_TOKEN")


def get_telegram_chat_id():
    """Chat ID Telegram (come stringa)."""
    return get_secret("TELEGRAM_CHAT_ID")


def get_elastic_user():
    return get_secret("ELASTIC_USER", "elastic")


def get_elastic_pass():
    return get_secret("ELASTIC_PASS")


def get_elastic_url():
    return get_secret("ELASTIC_URL", "https://127.0.0.1:9200")


def get_openrouter_key():
    return get_secret("OPENROUTER_API_KEY")


def get_gemini_key():
    """Gemini/Google AI key (usa OPENROUTER_API_KEY come fallback)."""
    return get_secret("GEMINI_KEY") or get_secret("OPENROUTER_API_KEY")


def get_wazuh_password():
    return get_secret("WAZUH_PASSWORD", "wazuh-wui")

def get_wazuh_user():
    return get_secret("WAZUH_USER", "wazuh-wui")



def reload_secrets():
    """Forza ricaricamento cache (utile dopo modifiche a secrets.env)."""
    global _loaded, _cache
    with _cache_lock:
        _cache = _load_secrets_file()
        _loaded = True
    return _cache


# Test rapido se eseguito direttamente
if __name__ == "__main__":
    print("=== TEST SECRET LOADER ===")
    secrets = reload_secrets()
    print(f"Chiavi caricate: {list(secrets.keys())}")
    print(f"TELEGRAM_BOT_TOKEN: {'***' + get_telegram_token()[-6:] if get_telegram_token() else 'MANCANTE'}")
    print(f"TELEGRAM_CHAT_ID: {get_telegram_chat_id() or 'MANCANTE'}")
    print(f"ELASTIC_USER: {get_elastic_user()}")
    print(f"ELASTIC_PASS: {'presente' if get_elastic_pass() else 'MANCANTE'}")
    print(f"OPENROUTER_API_KEY: {'***' + get_openrouter_key()[-6:] if get_openrouter_key() else 'MANCANTE'}")
