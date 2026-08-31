"""
AI Autopilot v2 - Integration Hooks (FASE 31 - Step 6)

Hooks minimamente invasivi per integrare l'Autopilot nei moduli esistenti.

Strategia:
- Ogni hook verifica se autopilot è enabled
- Ogni hook usa thread-local per evitare recursion loops
- Ogni hook ritorna una Decision (che il chiamante può usare per validare/loggare)
- Se autopilot disabilitato o in recursion, ritorna None (no-op)

Hooks disponibili:
1. hook_pre_investigate(target) → valida investigazione prima di lanciare
2. hook_pre_ban(target, context) → valida ban prima di eseguire
3. hook_on_correlation(target, correlation_data) → analizza multi-vector attack

Author: Nanobot Team
Version: 1.0.0
"""

import logging
import threading
from typing import Optional, Dict, Any

logger = logging.getLogger("autopilot.hooks")

# Thread-local storage per recursion guard
_thread_local = threading.local()


def _is_in_autopilot_context() -> bool:
    """Verifica se siamo già dentro un contesto autopilot (evita recursion)"""
    return getattr(_thread_local, 'in_autopilot', False)


def _enter_autopilot_context():
    """Marca il thread come dentro contesto autopilot"""
    _thread_local.in_autopilot = True


def _exit_autopilot_context():
    """Esce dal contesto autopilot"""
    _thread_local.in_autopilot = False


def _get_engine():
    """Lazy load dell'autopilot engine"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        return get_autopilot_engine()
    except Exception as e:
        logger.warning(f"[HOOKS] Autopilot import failed: {e}")
        return None


# ================================================================
# HOOK 1: PRE-INVESTIGATE
# ================================================================

def hook_pre_investigate(target: str, context: Dict[str, Any] = None) -> Optional[Dict]:
    """
    Hook chiamato PRIMA di lanciare un'investigazione.

    L'Autopilot analizza il target e ritorna una Decision che può:
    - Confermare l'investigazione
    - Suggerire una pipeline diversa (es: baseline invece di run)
    - Aggiungere azioni extra (ban, notify)
    - Bloccare l'investigazione (se whitelisted)

    Args:
        target: IP/host/user da investigare
        context: Contesto opzionale (pipeline, trigger, severity)

    Returns:
        Dict con Decision details, None se hook disabilitato/skipped

    Usage in auto_investigate/trigger.py:
        hook_result = hook_pre_investigate(ip, {'trigger': 'alert', 'severity': 'high'})
        if hook_result and hook_result.get('action_type') == 'no_action':
            logger.info(f"[AUTOPILOT] Skipping investigation for {ip} (whitelisted)")
            return None
    """
    # Recursion guard
    if _is_in_autopilot_context():
        logger.debug(f"[HOOKS] Skipping pre_investigate for {target} (already in autopilot)")
        return None

    engine = _get_engine()
    if not engine or not engine.is_enabled():
        return None

    try:
        _enter_autopilot_context()

        decision = engine.analyze_event(target, 'ip', context)

        if not decision:
            return None

        result = {
            'decision_id': decision.decision_id,
            'action_type': decision.action_type.value if hasattr(decision.action_type, 'value') else str(decision.action_type),
            'confidence': decision.confidence,
            'reason': decision.reason,
            'suggested_pipeline': None,
            'extra_actions': decision.actions
        }

        # Suggerimento pipeline basato su factors
        factors_text = " ".join(decision.risk_assessment.factors or []).lower()
        if 'behavioral' in factors_text or 'baseline' in factors_text:
            result['suggested_pipeline'] = 'baseline'
        elif decision.risk_assessment.unified_risk_score >= 70:
            result['suggested_pipeline'] = 'full'
        else:
            result['suggested_pipeline'] = 'run'

        logger.info(
            f"[HOOKS] pre_investigate({target}): "
            f"{result['action_type']} (confidence={decision.confidence})"
        )

        return result

    except Exception as e:
        logger.error(f"[HOOKS] pre_investigate error: {e}")
        return None
    finally:
        _exit_autopilot_context()


# ================================================================
# HOOK 2: PRE-BAN
# ================================================================

def hook_pre_ban(target: str, context: Dict[str, Any] = None) -> Optional[Dict]:
    """
    Hook chiamato PRIMA di eseguire un ban.

    L'Autopilot può:
    - Confermare il ban
    - Suggerire durata diversa
    - Aggiungere azioni complementari (isolate, notify)
    - Bloccare il ban (se whitelisted)

    Args:
        target: IP da bannare
        context: Contesto opzionale (risk_score, reason, duration)

    Returns:
        Dict con Decision details, None se hook disabilitato/skipped
    """
    if _is_in_autopilot_context():
        return None

    engine = _get_engine()
    if not engine or not engine.is_enabled():
        return None

    try:
        _enter_autopilot_context()

        decision = engine.analyze_event(target, 'ip', context)

        if not decision:
            return None

        result = {
            'decision_id': decision.decision_id,
            'action_type': decision.action_type.value if hasattr(decision.action_type, 'value') else str(decision.action_type),
            'confidence': decision.confidence,
            'reason': decision.reason,
            'approved': decision.action_type.value in ['ban', 'investigate'] if hasattr(decision.action_type, 'value') else True,
            'suggested_duration': None,
            'extra_actions': decision.actions
        }

        # Suggerimento durata basato su score
        score = decision.risk_assessment.unified_risk_score
        if score >= 90:
            result['suggested_duration'] = 'permanent'
        elif score >= 70:
            result['suggested_duration'] = '72h'
        elif score >= 40:
            result['suggested_duration'] = '24h'
        else:
            result['suggested_duration'] = '1h'

        logger.info(
            f"[HOOKS] pre_ban({target}): approved={result['approved']} "
            f"(duration={result['suggested_duration']}, score={score:.1f})"
        )

        return result

    except Exception as e:
        logger.error(f"[HOOKS] pre_ban error: {e}")
        return None
    finally:
        _exit_autopilot_context()


# ================================================================
# HOOK 3: ON-CORRELATION
# ================================================================

def hook_on_correlation(target: str, correlation_data: Dict[str, Any]) -> Optional[Dict]:
    """
    Hook chiamato quando viene rilevata una nuova correlazione multi-vector.

    L'Autopilot analizza il target con il contesto di correlation
    e può generare playbook dedicato (es: C2 Communication scenario).

    Args:
        target: IP coinvolto nella correlation
        correlation_data: Dati della correlation (vectors, severity, etc.)

    Returns:
        Dict con Decision details, None se hook disabilitato/skipped
    """
    if _is_in_autopilot_context():
        return None

    engine = _get_engine()
    if not engine or not engine.is_enabled():
        return None

    try:
        _enter_autopilot_context()

        # Arricchisci context con correlation data
        context = {
            'source': 'correlation_engine',
            'vectors': correlation_data.get('vectors', []),
            'severity': correlation_data.get('severity', 'HIGH'),
            'correlation_id': correlation_data.get('correlation_id')
        }

        decision = engine.analyze_event(target, 'ip', context)

        if not decision:
            return None

        result = {
            'decision_id': decision.decision_id,
            'action_type': decision.action_type.value if hasattr(decision.action_type, 'value') else str(decision.action_type),
            'confidence': decision.confidence,
            'reason': decision.reason,
            'playbook_generated': decision.playbook_generated,
            'extra_actions': decision.actions
        }

        logger.info(
            f"[HOOKS] on_correlation({target}): "
            f"{result['action_type']} (playbook={decision.playbook_generated})"
        )

        return result

    except Exception as e:
        logger.error(f"[HOOKS] on_correlation error: {e}")
        return None
    finally:
        _exit_autopilot_context()


# ================================================================
# UTILITY: Hook Status
# ================================================================

def get_hooks_status() -> Dict:
    """Ritorna stato degli hooks"""
    engine = _get_engine()
    return {
        'autopilot_enabled': engine.is_enabled() if engine else False,
        'available_hooks': [
            'hook_pre_investigate',
            'hook_pre_ban',
            'hook_on_correlation'
        ],
        'thread_in_context': _is_in_autopilot_context()
    }
