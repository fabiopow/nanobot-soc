"""
AI Autopilot v2 - Telegram Commands (FASE 31 - Step 8)

17 comandi modulari per controllare AI Autopilot da Telegram.

Comandi:
- Controllo: on, off, status
- Decisioni: decide, simulate, risk
- Playbook: playbook, scenarios
- Execution: exec
- Whitelist: whitelist add|remove|list
- Monitoring: hooks, history, stats

Author: Nanobot Team
Version: 1.0.0
"""

import logging
import json
from typing import Optional, List, Dict, Any
from datetime import datetime

logger = logging.getLogger("autopilot.commands")


def format_risk_badge(level: str) -> str:
    """Formatta badge colorato per risk level"""
    badges = {
        'critical': '🔴 CRITICAL',
        'high': '🟠 HIGH',
        'medium': '🟡 MEDIUM',
        'low': '🟢 LOW'
    }
    return badges.get(level.lower(), '⚪ UNKNOWN')


def format_action_badge(action: str) -> str:
    """Formatta badge per action type"""
    badges = {
        'ban': '🚫 BAN',
        'isolate': '🔒 ISOLATE',
        'investigate': '🔍 INVESTIGATE',
        'notify': '📢 NOTIFY',
        'monitor': '👁️ MONITOR',
        'no_action': '⏸️ NO ACTION'
    }
    return badges.get(action.lower(), f'⚙️ {action.upper()}')


# ============================================================
# CONTROL COMMANDS
# ============================================================

def cmd_on() -> str:
    """Attiva Autopilot"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        engine = get_autopilot_engine()
        engine.enable()
        return "✅ *AI Autopilot v2 ATTIVATO*\n\nSistema ora analizza eventi e prende decisioni automatiche."
    except Exception as e:
        return f"❌ Errore attivazione: {e}"


def cmd_off() -> str:
    """Disattiva Autopilot"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        engine = get_autopilot_engine()
        engine.disable()
        return "⛔ *AI Autopilot v2 DISATTIVATO*\n\nSistema in modalità manuale. Nessuna decisione automatica."
    except Exception as e:
        return f"❌ Errore disattivazione: {e}"


def cmd_status() -> str:
    """Mostra stato completo Autopilot"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        from modules.autopilot_action_executor import get_action_executor
        from modules.autopilot_hooks import get_hooks_status
        import sqlite3
        
        engine = get_autopilot_engine()
        status = engine.get_status()
        exec_stats = get_action_executor().get_execution_stats()
        hooks_status = get_hooks_status()
        
        # Risk distribution
        risk_dist = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
        action_dist = {}
        
        with sqlite3.connect(engine.db_path) as conn:
            cursor = conn.execute("""
                SELECT risk_level, COUNT(*) FROM autopilot_decisions
                WHERE timestamp > datetime('now', '-24 hours')
                GROUP BY risk_level
            """)
            for level, count in cursor.fetchall():
                if level in risk_dist:
                    risk_dist[level] = count
            
            cursor = conn.execute("""
                SELECT action_type, COUNT(*) FROM autopilot_decisions
                WHERE timestamp > datetime('now', '-24 hours')
                GROUP BY action_type
            """)
            for action, count in cursor.fetchall():
                action_dist[action] = count
        
        # Formatta output
        enabled_emoji = "🟢" if status.get('enabled') else "🔴"
        enabled_text = "ATTIVO" if status.get('enabled') else "DISATTIVO"
        
        output = f"""
*🤖 AI AUTOPILOT v2 - STATUS*

*Stato:* {enabled_emoji} *{enabled_text}*

*📊 Attività (24h):*
• Decisioni: *{status.get('recent_decisions_24h', 0)}*
• Azioni eseguite: *{exec_stats.get('total_successful_actions', 0)}*
• Playbook generati: *{status.get('total_playbooks', 0)}*

*⚖️ Risk Distribution:*
{format_risk_badge('critical')}: {risk_dist['critical']}
{format_risk_badge('high')}: {risk_dist['high']}
{format_risk_badge('medium')}: {risk_dist['medium']}
{format_risk_badge('low')}: {risk_dist['low']}

*🎯 Actions Taken:*
"""
        
        for action, count in sorted(action_dist.items(), key=lambda x: x[1], reverse=True):
            output += f"{format_action_badge(action)}: {count}\n"
        
        output += f"""
*🔗 Hooks Status:*
"""
        for hook in hooks_status.get('available_hooks', []):
            output += f"• ✅ {hook}\n"
        
        return output
    
    except Exception as e:
        return f"❌ Errore status: {e}"


# ============================================================
# DECISION COMMANDS
# ============================================================

def cmd_decide(target: str, target_type: str = 'ip') -> str:
    """Forza decisione su target"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        
        engine = get_autopilot_engine()
        decision = engine.analyze_event(target, target_type)
        
        if not decision:
            return f"⚠️ Nessuna decisione presa per *{target}*"
        
        output = f"""
*🎯 DECISIONE PRESA*

*Target:* `{target}` ({target_type})
*Action:* {format_action_badge(decision.action_type.value)}
*Risk Score:* {decision.risk_assessment.unified_risk_score:.1f}/100
*Confidence:* {decision.confidence * 100:.0f}%
*Reason:* {decision.reason}

*📋 Playbook:* {'✅ Generato' if decision.playbook_generated else '❌ Non generato'}

*🎬 Actions:*
"""
        
        for action in decision.actions:
            output += f"• {action.get('action', 'unknown')}: {action.get('description', 'N/A')}\n"
        
        return output
    
    except Exception as e:
        return f"❌ Errore decide: {e}"


def cmd_simulate(scenario: str, target: str) -> str:
    """Simula scenario senza eseguire azioni"""
    try:
        from modules.autopilot_engine import get_autopilot_engine, RiskAssessment, RiskLevel, Decision, ActionType
        from modules.autopilot_playbook_generator import get_playbook_generator
        
        # Crea assessment simulato basato su scenario
        scenario_scores = {
            'c2_communication': {'ti': 85, 'correlation': 75, 'unified': 90, 'level': RiskLevel.CRITICAL},
            'brute_force': {'ti': 60, 'behavioral': 70, 'unified': 75, 'level': RiskLevel.HIGH},
            'malware_detected': {'ti': 90, 'behavioral': 80, 'unified': 95, 'level': RiskLevel.CRITICAL},
            'data_exfiltration': {'behavioral': 85, 'correlation': 70, 'unified': 80, 'level': RiskLevel.HIGH},
            'privilege_escalation': {'zero_trust': 85, 'unified': 85, 'level': RiskLevel.HIGH},
            'lateral_movement': {'correlation': 80, 'behavioral': 75, 'unified': 85, 'level': RiskLevel.HIGH},
            'phishing_attack': {'ti': 70, 'unified': 70, 'level': RiskLevel.HIGH},
            'vulnerability_exploit': {'devsecops': 85, 'unified': 75, 'level': RiskLevel.HIGH},
            'suspicious_behavior': {'behavioral': 65, 'unified': 50, 'level': RiskLevel.MEDIUM},
            'unknown_threat': {'ti': 50, 'unified': 60, 'level': RiskLevel.MEDIUM},
            'generic_response': {'unified': 30, 'level': RiskLevel.LOW}
        }
        
        if scenario not in scenario_scores:
            return f"❌ Scenario non valido. Opzioni: {', '.join(scenario_scores.keys())}"
        
        scores = scenario_scores[scenario]
        
        assessment = RiskAssessment(
            target=target,
            target_type='ip',
            devsecops_score=scores.get('devsecops', 0),
            zero_trust_score=scores.get('zero_trust', 0),
            correlation_score=scores.get('correlation', 0),
            ti_score=scores.get('ti', 0),
            autoban_score=scores.get('autoban', 0),
            xdr_score=scores.get('behavioral', 0),
            unified_risk_score=scores['unified'],
            risk_level=scores['level'],
            factors=[f"simulated_{scenario}"]
        )
        
        decision = Decision(
            decision_id=f"sim_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
            target=target,
            target_type='ip',
            risk_assessment=assessment,
            action_type=ActionType.INVESTIGATE,
            actions=[],
            confidence=0.95,
            reason=f"Simulated scenario: {scenario}"
        )
        
        # Genera playbook
        engine = get_autopilot_engine()
        playbook = engine.generate_playbook(assessment, decision)
        
        output = f"""
*🎭 SIMULAZIONE SCENARIO*

*Scenario:* {scenario.replace('_', ' ').title()}
*Target:* `{target}`
*Risk Score:* {assessment.unified_risk_score:.1f}/100 ({assessment.risk_level.value.upper()})

*📋 Playbook Generato:*
"""
        
        for step in playbook.get('steps', []):
            output += f"*{step['order']}.* [{step['module']}] {step['action']}\n"
            output += f"    _{step['description']}_\n"
        
        output += f"\n⏱️ *Durata stimata:* {playbook.get('estimated_duration_minutes', 0)} min"
        output += "\n\n⚠️ *Nota:* Simulazione, nessuna azione eseguita"
        
        return output
    
    except Exception as e:
        return f"❌ Errore simulate: {e}"


def cmd_risk(target: str, target_type: str = 'ip') -> str:
    """Analisi risk senza decisione"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        
        engine = get_autopilot_engine()
        assessment = engine.aggregate_risk_scores(target, target_type)
        
        output = f"""
*⚖️ RISK ANALYSIS*

*Target:* `{target}` ({target_type})
*Unified Score:* *{assessment.unified_risk_score:.1f}/100*
*Risk Level:* {format_risk_badge(assessment.risk_level.value)}

*📊 Individual Scores:*
• DevSecOps: {assessment.devsecops_score:.1f}
• Zero Trust: {assessment.zero_trust_score:.1f}
• Correlation: {assessment.correlation_score:.1f}
• Threat Intel: {assessment.ti_score:.1f}
• Autoban: {assessment.autoban_score:.1f}
• Behavioral: {assessment.xdr_score:.1f}

*🔍 Factors:*
"""
        
        for factor in assessment.factors[:10]:  # Max 10 factors
            output += f"• {factor}\n"
        
        return output
    
    except Exception as e:
        return f"❌ Errore risk: {e}"


# ============================================================
# PLAYBOOK COMMANDS
# ============================================================

def cmd_playbook(target: str = None) -> str:
    """Mostra playbook per target o ultimo"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        import sqlite3
        
        engine = get_autopilot_engine()
        
        with sqlite3.connect(engine.db_path) as conn:
            conn.row_factory = sqlite3.Row
            
            if target and target != 'last':
                # Cerca playbook per target specifico
                cursor = conn.execute("""
                    SELECT * FROM autopilot_playbooks
                    WHERE target = ?
                    ORDER BY created_at DESC
                    LIMIT 1
                """, (target,))
            else:
                # Ultimo playbook
                cursor = conn.execute("""
                    SELECT * FROM autopilot_playbooks
                    ORDER BY created_at DESC
                    LIMIT 1
                """)
            
            row = cursor.fetchone()
            
            if not row:
                return "⚠️ Nessun playbook trovato"
            
            playbook = dict(row)
            steps = json.loads(playbook['steps'])
            
            output = f"""
*📋 PLAYBOOK*

*Scenario:* {playbook['scenario'].replace('_', ' ').title()}
*Target:* `{playbook['target']}`
*Creato:* {playbook['created_at']}

*🎬 Steps ({len(steps)}):*
"""
            
            for step in steps[:10]:  # Max 10 steps
                output += f"*{step['order']}.* [{step['module']}] {step['action']}\n"
                if step.get('description'):
                    output += f"    _{step['description']}_\n"
            
            if len(steps) > 10:
                output += f"\n_... e altri {len(steps) - 10} steps_\n"
            
            output += f"\n⏱️ *Durata stimata:* {len(steps) * 5} min"
            
            return output
    
    except Exception as e:
        return f"❌ Errore playbook: {e}"


def cmd_scenarios() -> str:
    """Lista scenari disponibili"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        
        engine = get_autopilot_engine()
        scenarios = engine.list_available_scenarios()
        
        output = "*🎭 SCENARI DISPONIBILI*\n\n"
        output += "Usa: `/autopilot simulate <scenario> <target>`\n\n"
        
        for scenario in scenarios:
            name = scenario['scenario'].replace('_', ' ').title()
            output += f"*{name}*\n"
            output += f"  • {scenario['steps_count']} steps (~{scenario['estimated_minutes']}min)\n\n"
        
        return output
    
    except Exception as e:
        return f"❌ Errore scenarios: {e}"


# ============================================================
# EXECUTION COMMANDS
# ============================================================

def cmd_exec(decision_id: str = None) -> str:
    """Mostra execution report"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        import sqlite3
        
        engine = get_autopilot_engine()
        
        with sqlite3.connect(engine.db_path) as conn:
            conn.row_factory = sqlite3.Row
            
            if decision_id and decision_id != 'last':
                cursor = conn.execute("""
                    SELECT * FROM autopilot_execution_reports
                    WHERE decision_id = ?
                """, (decision_id,))
            else:
                cursor = conn.execute("""
                    SELECT * FROM autopilot_execution_reports
                    ORDER BY completed_at DESC
                    LIMIT 1
                """)
            
            row = cursor.fetchone()
            
            if not row:
                return "⚠️ Nessun execution report trovato"
            
            report = dict(row)
            results = json.loads(report['results'])
            
            output = f"""
*📊 EXECUTION REPORT*

*Decision ID:* `{report['decision_id']}`
*Target:* `{report['target']}`
*Started:* {report['started_at']}
*Completed:* {report['completed_at']}

*Risultato:*
• Totale azioni: *{report['total_actions']}*
• Successi: *{report['successful']}* ✅
• Fallimenti: *{report['failed']}* ❌

*🎬 Actions:*
"""
            
            for result in results:
                status = "✅" if result['success'] else "❌"
                output += f"{status} *{result['action']}* [{result['module']}]\n"
                output += f"   _{result['message']}_\n"
            
            return output
    
    except Exception as e:
        return f"❌ Errore exec: {e}"


# ============================================================
# WHITELIST COMMANDS
# ============================================================

def cmd_whitelist(action: str, target: str = None) -> str:
    """Gestisci whitelist"""
    try:
        from modules.autopilot_decision_engine import get_decision_engine
        
        dec_engine = get_decision_engine()
        
        if action == 'add':
            if not target:
                return "❌ Uso: `/autopilot whitelist add <ip>`"
            dec_engine.add_to_whitelist(target)
            return f"✅ *{target}* aggiunto alla whitelist"
        
        elif action == 'remove':
            if not target:
                return "❌ Uso: `/autopilot whitelist remove <ip>`"
            dec_engine.remove_from_whitelist(target)
            return f"✅ *{target}* rimosso dalla whitelist"
        
        elif action == 'list':
            output = "*🛡️ WHITELIST*\n\n"
            for ip in sorted(dec_engine.whitelist):
                output += f"• `{ip}`\n"
            output += f"\n*Totale:* {len(dec_engine.whitelist)} IP"
            return output
        
        else:
            return "❌ Uso: `/autopilot whitelist add|remove|list [ip]`"
    
    except Exception as e:
        return f"❌ Errore whitelist: {e}"


# ============================================================
# MONITORING COMMANDS
# ============================================================

def cmd_hooks() -> str:
    """Mostra status hooks"""
    try:
        from modules.autopilot_hooks import get_hooks_status
        
        status = get_hooks_status()
        
        output = f"""
*🔗 HOOKS STATUS*

*Autopilot Engine:* {'🟢 Active' if status.get('autopilot_enabled') else '🔴 Disabled'}

*Hooks Disponibili:*
"""
        
        for hook in status.get('available_hooks', []):
            output += f"• ✅ {hook}\n"
        
        output += f"\n*Thread Context:* {'⚠️ In context' if status.get('thread_in_context') else '✅ Not in context'}"
        
        return output
    
    except Exception as e:
        return f"❌ Errore hooks: {e}"


def cmd_history(limit: int = 10) -> str:
    """Mostra ultime decisioni"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        
        engine = get_autopilot_engine()
        history = engine.get_decision_history(limit)
        
        if not history:
            return "⚠️ Nessuna decisione in history"
        
        output = f"*📜 ULTIME {len(history)} DECISIONI*\n\n"
        
        for decision in history:
            time = decision.get('timestamp', 'N/A')[:16]  # YYYY-MM-DD HH:MM
            output += f"*{time}* - `{decision['target']}`\n"
            output += f"  {format_action_badge(decision['action_type'])} | "
            output += f"Risk: {decision['risk_score']:.1f} | "
            output += f"Conf: {decision['confidence'] * 100:.0f}%\n"
            output += f"  _{decision['reason'][:60]}_\n\n"
        
        return output
    
    except Exception as e:
        return f"❌ Errore history: {e}"


def cmd_stats() -> str:
    """Statistiche aggregate"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        from modules.autopilot_action_executor import get_action_executor
        import sqlite3
        
        engine = get_autopilot_engine()
        exec_stats = get_action_executor().get_execution_stats()
        
        with sqlite3.connect(engine.db_path) as conn:
            # Top 5 target più analizzati
            cursor = conn.execute("""
                SELECT target, COUNT(*) as count
                FROM autopilot_decisions
                GROUP BY target
                ORDER BY count DESC
                LIMIT 5
            """)
            top_targets = cursor.fetchall()
            
            # Success rate
            cursor = conn.execute("""
                SELECT 
                    COUNT(*) as total,
                    SUM(CASE WHEN executed = 1 THEN 1 ELSE 0 END) as executed
                FROM autopilot_decisions
            """)
            row = cursor.fetchone()
            total_decisions = row[0] if row else 0
            executed_decisions = row[1] if row else 0
            success_rate = (executed_decisions / total_decisions * 100) if total_decisions > 0 else 0
        
        output = f"""
*📈 STATISTICHE AUTOPILOT*

*📊 Esecuzioni:*
• Totale: *{exec_stats.get('total_executions', 0)}*
• Azioni successful: *{exec_stats.get('total_successful_actions', 0)}*
• Azioni failed: *{exec_stats.get('total_failed_actions', 0)}*
• Ultime 24h: *{exec_stats.get('last_24h', 0)}*

*🎯 Decisioni:*
• Totale: *{total_decisions}*
• Eseguite: *{executed_decisions}*
• Success rate: *{success_rate:.1f}%*

*🔥 Top 5 Target:*
"""
        
        for target, count in top_targets:
            output += f"• `{target}` - {count} decisioni\n"
        
        return output
    
    except Exception as e:
        return f"❌ Errore stats: {e}"


# ============================================================
# MAIN HANDLER
# ============================================================

def handle_autopilot_command(args: List[str]) -> str:
    """
    Handler principale per tutti i comandi /autopilot.
    
    Args:
        args: Lista argomenti dopo /autopilot
    
    Returns:
        Messaggio formattato per Telegram
    """
    if not args:
        return """
*🤖 AI AUTOPILOT v2 - COMANDI*

*Controllo:*
`/autopilot on|off|status`

*Decisioni:*
`/autopilot decide <target>`
`/autopilot simulate <scenario> <target>`
`/autopilot risk <target>`

*Playbook:*
`/autopilot playbook [target|last]`
`/autopilot scenarios`

*Execution:*
`/autopilot exec [decision_id|last]`

*Whitelist:*
`/autopilot whitelist add|remove|list [ip]`

*Monitoring:*
`/autopilot hooks`
`/autopilot history [N]`
`/autopilot stats`
"""
    
    subcommand = args[0].lower()
    
    # Control commands
    if subcommand == 'on':
        return cmd_on()
    elif subcommand == 'off':
        return cmd_off()
    elif subcommand == 'status':
        return cmd_status()
    
    # Decision commands
    elif subcommand == 'decide':
        if len(args) < 2:
            return "❌ Uso: `/autopilot decide <target>`"
        return cmd_decide(args[1])
    
    elif subcommand == 'simulate':
        if len(args) < 3:
            return "❌ Uso: `/autopilot simulate <scenario> <target>`"
        return cmd_simulate(args[1], args[2])
    
    elif subcommand == 'risk':
        if len(args) < 2:
            return "❌ Uso: `/autopilot risk <target>`"
        return cmd_risk(args[1])
    
    # Playbook commands
    elif subcommand == 'playbook':
        target = args[1] if len(args) > 1 else 'last'
        return cmd_playbook(target)
    
    elif subcommand == 'scenarios':
        return cmd_scenarios()
    
    # Execution commands
    elif subcommand == 'exec':
        decision_id = args[1] if len(args) > 1 else 'last'
        return cmd_exec(decision_id)
    
    # Whitelist commands
    elif subcommand == 'whitelist':
        if len(args) < 2:
            return "❌ Uso: `/autopilot whitelist add|remove|list [ip]`"
        action = args[1]
        target = args[2] if len(args) > 2 else None
        return cmd_whitelist(action, target)
    
    # Monitoring commands
    elif subcommand == 'hooks':
        return cmd_hooks()
    
    elif subcommand == 'history':
        limit = int(args[1]) if len(args) > 1 and args[1].isdigit() else 10
        return cmd_history(limit)
    
    elif subcommand == 'stats':
        return cmd_stats()
    
    else:
        return f"❌ Comando sconosciuto: `{subcommand}`\n\nUsa `/autopilot` per vedere tutti i comandi."
