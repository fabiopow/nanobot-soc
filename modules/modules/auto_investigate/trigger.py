"""
Investigation Trigger: punto di ingresso per investigazioni automatiche e manuali
"""
import asyncio
import logging

# Autopilot v2 integration (FASE 31 - Step 6)
try:
    from modules.autopilot_hooks import hook_pre_investigate
except ImportError:
    hook_pre_investigate = None

import threading
from datetime import datetime
from .store import is_enabled
from .cooldown import is_in_cooldown, clear_cooldown
from .pipeline import run_pipeline
from .report import build_report, save_report
from .config import MAX_INVESTIGATIONS_PER_HOUR
from . import alert_config

logger = logging.getLogger(__name__)

# Contatore globale per rate limiting (reset ogni ora)
_investigation_count = 0
_counter_reset_time = 0


def _is_whitelisted(ip: str) -> bool:
    """Controlla se IP è in whitelist (categorie ban/soc)"""
    try:
        from modules.whitelist_manager import load_whitelist
        
        for category in alert_config.WHITELIST_CATEGORIES:
            wl = load_whitelist(category)
            if wl and ip.lower() in wl:
                logger.debug(f"[Trigger] IP {ip} in whitelist categoria {category}")
                return True
        
        return False
    except Exception as e:
        logger.warning(f"[Trigger] Errore check whitelist: {e}")
        return False


def check_behavioral_trigger(ip: str, drift: dict, stability: dict, risk: dict):
    """
    Hook chiamato da persona_engine.py dopo il calcolo di drift/stability/risk.
    Triggera investigazione automatica se UNA qualsiasi soglia è superata.
    
    Args:
        ip: IP target
        drift: dict con instability_score, direction, etc.
        stability: dict con psi, stability (stringa)
        risk: dict con risk_score, risk_level
    """
    # 1. Check se auto-investigation è attivo
    if not is_enabled():
        return
    
    # 2. Verifica whitelist
    if _is_whitelisted(ip):
        logger.debug(f"[Trigger] IP {ip} in whitelist, skip behavioral trigger")
        return
    
    # 3. Cooldown specifico per behavioral trigger (per evitare spam)
    behavioral_cooldown_key = f"behavioral:{ip}"
    if is_in_cooldown(behavioral_cooldown_key):
        logger.debug(f"[Trigger] Behavioral cooldown attivo per {ip}, skip")
        return
    
    # 4. Verifica soglie
    triggered = False
    trigger_reasons = []
    
    # Check drift (instability_score)
    if drift and drift.get("instability_score", 0) >= alert_config.MIN_INSTABILITY_SCORE:
        triggered = True
        trigger_reasons.append(f"drift.instability_score={drift.get('instability_score')} >= {alert_config.MIN_INSTABILITY_SCORE}")
    
    # Check risk (risk_score o risk_level)
    if risk:
        if risk.get("risk_score", 0) >= alert_config.MIN_RISK_SCORE:
            triggered = True
            trigger_reasons.append(f"risk.risk_score={risk.get('risk_score')} >= {alert_config.MIN_RISK_SCORE}")
        
        if risk.get("risk_level") in alert_config.RISK_LEVELS_TRIGGER:
            triggered = True
            trigger_reasons.append(f"risk.risk_level={risk.get('risk_level')} in {alert_config.RISK_LEVELS_TRIGGER}")
    
    # Check stability (psi o stability stringa)
    if stability:
        if stability.get("psi", 100) <= alert_config.MAX_PSI_SCORE:
            triggered = True
            trigger_reasons.append(f"stability.psi={stability.get('psi')} <= {alert_config.MAX_PSI_SCORE}")
        
        if stability.get("stability") in alert_config.STABILITY_LEVELS_TRIGGER:
            triggered = True
            trigger_reasons.append(f"stability.stability={stability.get('stability')} in {alert_config.STABILITY_LEVELS_TRIGGER}")
    
    # 5. Se nessuna soglia superata, skip
    if not triggered:
        return
    
    # 6. Notifica e avvia investigazione in thread separato
    logger.warning(f"[Trigger] Behavioral trigger per {ip}: {', '.join(trigger_reasons)}")
    
    # Esegui in thread per non bloccare persona_engine
    def _run_investigation():
        try:
            # Notifica Telegram
            try:
                from nanobot import send_message, get_telegram_chat_id
                chat_id = get_telegram_chat_id()
                if chat_id:
                    send_message(
                        chat_id,
                        f"🚨 **Behavioral Anomaly Detected**\n"
                        f"🎯 Target: `{ip}`\n"
                        f"⚡ Trigger: {', '.join(trigger_reasons)}\n"
                        f"🔍 Avvio investigazione automatica (FULL)..."
                    )
            except Exception as tg_err:
                logger.warning(f"[Trigger] Errore notifica Telegram: {tg_err}")
            
            # Esegui investigazione (sync wrapper per async)
            async def _run():
                trigger_info = {
                    "source": "BEHAVIORAL_TRIGGER",
                    "severity": "high",
                    "reasons": trigger_reasons,
                }
                success, msg = await _execute_investigation(ip, trigger_info, bypass_cooldown=False)
                
                if success:
                    # Set behavioral cooldown
                    from .cooldown import set_cooldown
                    set_cooldown(behavioral_cooldown_key)
                    logger.info(f"[Trigger] Behavioral investigation completata per {ip}")
                else:
                    logger.warning(f"[Trigger] Behavioral investigation fallita per {ip}: {msg}")
            
            # Esegui async
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop.run_until_complete(_run())
            loop.close()
        
        except Exception as e:
            logger.error(f"[Trigger] Errore behavioral trigger per {ip}: {e}", exc_info=True)
    
    thread = threading.Thread(target=_run_investigation, daemon=True, name=f"BehavioralTrigger-{ip}")
    thread.start()


def _check_rate_limit() -> bool:
    """Controlla se abbiamo superato il rate limit orario"""
    import time
    global _investigation_count, _counter_reset_time
    
    now = time.time()
    
    # Reset contatore ogni ora
    if now - _counter_reset_time > 3600:
        _investigation_count = 0
        _counter_reset_time = now
    
    if _investigation_count >= MAX_INVESTIGATIONS_PER_HOUR:
        logger.warning(f"[RateLimit] Superato limite di {MAX_INVESTIGATIONS_PER_HOUR}/ora")
        return False
    
    return True


async def _execute_investigation(target_ip: str, trigger_info: dict, bypass_cooldown: bool = False) -> tuple:
    # Autopilot v2 hook: valida investigazione prima di lanciare
    if hook_pre_investigate is not None:
        try:
            hook_result = hook_pre_investigate(target_ip, {'trigger': 'behavioral', 'source': 'trigger.py'})
            if hook_result and hook_result.get('action_type') == 'no_action':
                logger.info(f"[AUTOPILOT HOOK] Skipping investigation for {target_ip}: {hook_result.get('reason')}")
                return None, hook_result.get('reason', 'Skipped by autopilot')
        except Exception as e:
            logger.warning(f"[AUTOPILOT HOOK] Hook error (continuing): {e}")

    """
    Logica core dell'investigazione (usata sia da automatico che da manuale).
    Ritorna (success: bool, message: str)
    """
    global _investigation_count
    
    # Check cooldown (skip se bypass_cooldown=True)
    if not bypass_cooldown and is_in_cooldown(target_ip):
        return False, f"⏸️ **Cooldown attivo**: `{target_ip}` già investigato di recente. Usa `/auto_investigate run {target_ip} force` per forzare."
    
    # Check rate limit (solo per automatico, non per run manuale)
    if not bypass_cooldown and not _check_rate_limit():
        return False, f"🚫 **Rate limit**: superate {MAX_INVESTIGATIONS_PER_HOUR} investigazioni nell'ultima ora"
    
    if not bypass_cooldown:
        _investigation_count += 1
    
    try:
        # Esegui pipeline
        results = await run_pipeline(target_ip)
        
        # Costruisci report
        report_text = build_report(target_ip, results, trigger_info)
        
        # Salva report su filesystem
        filepath = save_report(report_text, target_ip)
        
        # Invia a Telegram
        try:
            from nanobot import send_message, get_telegram_chat_id
            chat_id = get_telegram_chat_id()
            if chat_id:
                send_message(chat_id, report_text)
                logger.info(f"[Trigger] Report inviato a Telegram")
        except Exception as tg_err:
            logger.error(f"[Trigger] Errore invio Telegram: {tg_err}")
        
        # Log risultato
        file_info = f"\n💾 Report salvato: `{filepath}`" if filepath else ""
        return True, f"✅ **Investigazione completata per** `{target_ip}`{file_info}"
    
    except Exception as e:
        logger.error(f"[Trigger] Errore investigazione: {e}")
        return False, f"❌ **Errore investigazione**: {str(e)[:200]}"


async def on_alert(alert: dict):
    """
    Chiamato automaticamente quando arriva un alert.
    Decide se attivare investigazione automatica.
    
    alert: dict con chiavi 'target_ip', 'severity', 'source', 'message'
    """
    # 1. Check se auto-investigation è attivo
    if not is_enabled():
        return
    
    # 2. Estrai target IP
    target_ip = alert.get("target_ip")
    if not target_ip:
        logger.debug("[Trigger] Alert senza target_ip, skip")
        return
    
    # 3. Check severity
    severity = alert.get("severity", "low").lower()
    from .config import MIN_SEVERITY
    severity_levels = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    
    if severity_levels.get(severity, 0) < severity_levels.get(MIN_SEVERITY, 3):
        logger.debug(f"[Trigger] Severity {severity} < {MIN_SEVERITY}, skip")
        return
    
    # 4. Avvia investigazione (con tutti i check automatici)
    logger.info(f"[Trigger] Avvio auto-investigazione su {target_ip}")
    success, msg = await _execute_investigation(target_ip, alert, bypass_cooldown=False)
    
    if not success:
        logger.info(f"[Trigger] Auto-investigazione saltata: {msg}")


def run_manual(target_ip: str, force: bool = False) -> str:
    """
    Esecuzione manuale di investigazione su IP specifico.
    Chiamato dal comando Telegram: /auto_investigate run <IP>
    
    Args:
        target_ip: IP da investigare
        force: se True, bypassa cooldown e rate limit
    
    Returns:
        Messaggio di risultato da inviare a Telegram
    """
    import ipaddress
    
    # Validazione IP
    try:
        ipaddress.ip_address(target_ip)
    except ValueError:
        return f"❌ **IP non valido**: `{target_ip}`"
    
    # Wrapper sync per chiamata async
    async def _run():
        trigger_info = {
            "source": "MANUAL_RUN",
            "severity": "manual",
        }
        success, msg = await _execute_investigation(
            target_ip, 
            trigger_info, 
            bypass_cooldown=force
        )
        return msg
    
    try:
        # Esegui il coroutine
        loop = asyncio.new_event_loop()
        try:
            result = loop.run_until_complete(_run())
            return result
        finally:
            loop.close()
    
    except RuntimeError:
        # Se c'è già un loop in esecuzione (es. dentro Telegram handler)
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor() as pool:
            future = pool.submit(asyncio.run, _run())
            return future.result(timeout=300)  # 5 minuti timeout
    
    except Exception as e:
        logger.error(f"[Trigger] Errore run_manual: {e}")
        return f"❌ **Errore esecuzione**: {str(e)[:200]}"
