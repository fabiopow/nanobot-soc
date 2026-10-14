import json
import os

from modules.risk_score import calculate_risk
from modules.campaigns_advanced import detect_advanced_campaigns
from modules.ban_manager import ban_ip
from modules.soar_cooldown import check_and_set_cooldown
from logger import log_info
from modules.intelligence import load_events

POLICY_PATH = "/opt/nanobot/response_policy.json"


def load_policy():
    if not os.path.exists(POLICY_PATH):
        return {"rules": [], "default_action": "alert"}
    with open(POLICY_PATH, "r") as f:
        return json.load(f)


def evaluate_ip(ip, events_for_ip):
    policy = load_policy()
    rules = policy.get("rules", [])
    default_action = policy.get("default_action", "alert")

    risk = calculate_risk(ip)
    total_events = len(events_for_ip)
    categories = {e.get("category", "") for e in events_for_ip}

    # campagna?
    all_events = load_events()
    camps = detect_advanced_campaigns(all_events)
    part_of_campaign = any(
        ip in [x[0] for x in c["ips"]] for c in camps
    )

    context = {
        "risk": risk,
        "total_events": total_events,
        "categories": categories,
        "part_of_campaign": part_of_campaign,
    }

    # Explanation Engine v2
    log_info(f"[IPS][CTX] IP={ip} | risk={risk} | events={total_events} | categories={list(categories)} | campaign={part_of_campaign}")

    for rule in rules:
        rule_name = rule.get("name", "Unnamed rule")
        conds = rule.get("conditions", {})

        matched, explanation = match_rule_with_explanation(conds, context)

        if matched:
            log_info(f"[IPS][MATCH] Regola soddisfatta: '{rule_name}' → azione={rule.get('action')}")
            return rule.get("action", default_action), rule.get("reason", "")

        else:
            log_info(f"[IPS][NO MATCH] Regola '{rule_name}' NON soddisfatta: {explanation}")

    log_info(f"[IPS][DEFAULT] Nessuna regola matchata → azione={default_action}")
    return default_action, "Default policy"


def match_rule_with_explanation(conds, ctx):
    """
    Versione estesa: ritorna (True/False, spiegazione)
    """

    risk = ctx["risk"]
    total_events = ctx["total_events"]
    categories = ctx["categories"]
    part_of_campaign = ctx["part_of_campaign"]

    # 1) min_risk
    min_risk = conds.get("min_risk")
    if min_risk is not None and risk < min_risk:
        return False, f"risk {risk} < min_risk {min_risk}"

    # 2) max_risk
    max_risk = conds.get("max_risk")
    if max_risk is not None and risk > max_risk:
        return False, f"risk {risk} > max_risk {max_risk}"

    # 3) min_events
    min_events = conds.get("min_events")
    if min_events is not None and total_events < min_events:
        return False, f"eventi {total_events} < min_events {min_events}"

    # 4) max_events
    max_events = conds.get("max_events")
    if max_events is not None and total_events > max_events:
        return False, f"eventi {total_events} > max_events {max_events}"

    # 5) categories_contains
    categories_contains = conds.get("categories_contains", [])
    if categories_contains:
        if not any(c in str(cat) for cat in categories for c in categories_contains):
            return False, f"categorie {categories} non contengono {categories_contains}"

    # 6) part_of_campaign
    require_campaign = conds.get("part_of_campaign")
    if require_campaign is True and not part_of_campaign:
        return False, "IP non parte di una campagna"

    return True, "Tutte le condizioni soddisfatte"


def auto_response_for_ip(ip, events_for_ip):
    # Valuta la policy IPS per questo IP
    action, reason = evaluate_ip(ip, events_for_ip)

    # PATCH: evita crash se action o reason non sono validi
    if not isinstance(action, str):
        action = "ignore"
    if not isinstance(reason, str):
        reason = "Nessuna motivazione disponibile"

    # PATCH: normalizza action in lowercase
    action = action.lower()

    if action == "ban":
        # === COOLDOWN INTELLIGENTE (Step 05) ===
        if check_and_set_cooldown(ip, "auto_ban", cooldown_minutes=10):
            log_info(f"[IPS][COOLDOWN] 🛑 Auto-ban bloccato per {ip} (cooldown attivo)")
            return f"Auto-ban bloccato per {ip}: cooldown attivo (10 min)"
        
        ban_ip(ip, reason=reason)
        log_info(f"[IPS] BAN {ip}: {reason}")
        return f"BAN eseguito per {ip}: {reason}"

    elif action == "alert":
        log_info(f"[IPS] ALERT {ip}: {reason}")
        return f"ALERT per {ip}: {reason}"

    elif action == "ignore":
        log_info(f"[IPS] IGNORE {ip}: {reason}")
        return f"IGNORA {ip}: {reason}"

    else:
        # fallback sicuro
        log_info(f"[IPS] LOG ONLY {ip}: {reason}")
        return f"LOG ONLY {ip}: {reason}"
