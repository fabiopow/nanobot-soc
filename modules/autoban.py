# Autopilot v2 integration (FASE 31 - Step 6)
try:
    from modules.autopilot_hooks import hook_pre_ban
except ImportError:
    hook_pre_ban = None


import json
from logger import log_info, log_error

# Nuovo IPS 3.0
from modules.auto_response import auto_response_for_ip
from modules.intelligence import load_events   # <-- IMPORT CORRETTO

CONFIG_PATH = "/opt/nanobot/config.json"


def load_config():
    try:
        with open(CONFIG_PATH, "r") as f:
            return json.load(f)
    except Exception as e:
        log_error(f"[AUTOBAN] Errore lettura config.json: {e}")
        return {}


def autoban_if_needed(ip, risk_score=None):
    # Autopilot v2 hook: valida ban prima di eseguire
    if hook_pre_ban is not None:
        try:
            hook_result = hook_pre_ban(ip, {'source': 'autoban', 'risk_score': risk_score})
            if hook_result and not hook_result.get('approved', True):
                log_info(f"[AUTOPILOT HOOK] Ban rejected for {ip}: {hook_result.get('reason')}")
                return {'banned': False, 'reason': 'rejected_by_autopilot', 'hook_result': hook_result}
        except Exception as e:
            log_error(f"[AUTOPILOT HOOK] Hook error (continuing): {e}")

    """
    Wrapper compatibile con il vecchio sistema.
    Ora usa il nuovo motore IPS basato su policy.

    Policy Explanation Engine (versione 1):
    - Spiega perché NON viene presa nessuna azione
      (no eventi, nessuna regola matchata, IP whitelisted, ecc.)
    """

    # PATCH: accetta anche risk_score = 0 (caso "ignore")
    if risk_score is not None and not isinstance(risk_score, dict):
        if risk_score == 0:
            # Caso previsto: IP ignorato dalla policy
            return None
        log_error(f"[IPS] Risk score non valido per {ip}: {risk_score}")
        return None

    # 1) Carica tutti gli eventi relativi a questo IP
    try:
        events = load_events(ip_filter=ip)
    except Exception as e:
        log_error(f"[IPS] Errore load_events per {ip}: {e}")
        return None

    if not events:
        # Explanation: nessun evento → niente IPS
        log_info(f"[IPS][EXPLAIN] Nessuna azione per {ip}: nessun evento Suricata trovato.")
        return None

    # 2) Esegui decisione IPS basata su policy
    try:
        result = auto_response_for_ip(ip, events)
    except Exception as e:
        log_error(f"[IPS] Errore auto_response per {ip}: {e}")
        return None

    # PATCH: evita crash se result non è una stringa
    if not isinstance(result, str):
        log_info(f"[IPS][EXPLAIN] Nessuna azione per {ip}: risultato non valido ({result}).")
        return None

    # 3) Spiegazione del risultato
    if result:
        log_info(f"[IPS][ACTION] {result}")
    else:
        log_info(f"[IPS][EXPLAIN] Nessuna azione per {ip}: nessuna regola IPS ha matchato o azione = ignore.")

    return result
