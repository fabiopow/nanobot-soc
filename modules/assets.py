import json
import os
import logging

logger = logging.getLogger("nanobot")
ASSETS_PATH = "/opt/nanobot/config/critical_assets.json"

def get_asset_role(ip):
    """Recupera il ruolo dell'asset senza dipendenze da altri moduli."""
    if not os.path.exists(ASSETS_PATH):
        return None
    try:
        with open(ASSETS_PATH, 'r') as f:
            assets = json.load(f)
            asset_data = assets.get(ip)
            if asset_data:
                return asset_data.get('role', 'CRITICAL_NODE')
    except Exception as e:
        logger.error(f"❌ Errore lettura assets: {e}")
    return None

def get_asset_name(ip):
    """Naming engine semplificato per evitare dipendenze."""
    # Se hai già un naming engine, questa è la versione neutra
    role = get_asset_role(ip)
    return role if role else ip
