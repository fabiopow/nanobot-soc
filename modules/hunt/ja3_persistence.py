import json
import os
import logging

DB_PATH = "data/ja3_inventory.json"

def save_ja3_fingerprint(ip, ja3_hash):
    """Salva o aggiorna l'impronta JA3 per un IP specifico."""
    if not ja3_hash: return
    
    inventory = load_ja3_inventory()
    # Aggiorna solo se è diverso o nuovo
    if inventory.get(ip) != ja3_hash:
        inventory[ip] = ja3_hash
        try:
            os.makedirs("data", exist_ok=True)
            with open(DB_PATH, "w") as f:
                json.dump(inventory, f, indent=4)
        except Exception as e:
            logging.error(f"Errore salvataggio JA3 inventory: {e}")

def load_ja3_inventory():
    """Carica il database delle impronte JA3."""
    if not os.path.exists(DB_PATH):
        return {}
    try:
        with open(DB_PATH, "r") as f:
            return json.load(f)
    except Exception:
        return {}

def get_known_ja3(ip):
    """Restituisce il JA3 conosciuto per un IP."""
    return load_ja3_inventory().get(ip)
