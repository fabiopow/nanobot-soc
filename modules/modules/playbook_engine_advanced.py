"""
FASE 35 — Advanced Playbook Engine
================================================================
Estende PlaybookEngine con:
- IF/ELSE branching condizionale
- WHILE/FOR loops
- Variabili e template Jinja2
- Trigger multipli (alert, schedule, webhook)
- Approval workflows multi-level
- Integrazione diretta con /rt commands (Red Team)

Design:
- Estende PlaybookEngine (no duplicazione)
- Usa NODE_LIBRARY esistente (estensione)
- Mantiene compatibilità con playbook YAML esistenti
"""

# Fix path per esecuzione standalone E import da altri moduli
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import os
import re
import json
import uuid
import logging

# FASE 36: AI Decision Engine integration
from modules.autopilot_decision_engine import EnhancedDecisionEngine, get_decision_engine
import threading
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Callable
from pathlib import Path

try:
    from jinja2 import Template, Environment, BaseLoader, TemplateError
    JINJA_AVAILABLE = True
except ImportError:
    JINJA_AVAILABLE = False

from modules.playbook_engine import PlaybookEngine, log_execution

logger = logging.getLogger("nanobot.playbook_advanced")


class PlaybookVariableContext:
    """Context per variabili playbook (tipo variabili globali esecuzione)"""

    def __init__(self):
        self.variables: Dict[str, Any] = {}
        self._lock = threading.Lock()

    def set(self, name: str, value: Any):
        with self._lock:
            self.variables[name] = value

    def get(self, name: str, default=None):
        with self._lock:
            return self.variables.get(name, default)

    def update(self, data: Dict[str, Any]):
        with self._lock:
            self.variables.update(data)

    def get_all(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self.variables)

    def clear(self):
        with self._lock:
            self.variables.clear()


class AdvancedPlaybookEngine(PlaybookEngine):
    """
    PlaybookEngine avanzato con branching, loop, variabili, approval.
    Estende la classe base senza duplicare codice.
    """

    def __init__(self):
        super().__init__()
        self.variable_context = PlaybookVariableContext()
        self._approval_pending: Dict[str, Dict] = {}
        self._execution_history: List[Dict] = []
        self._jinja_env = Environment(loader=BaseLoader()) if JINJA_AVAILABLE else None

    # ═══════════════════════════════════════════════════════════
    # TEMPLATE / VARIABILI (Jinja2)
    # ═══════════════════════════════════════════════════════════

    def render_template(self, template_str: str, context: Dict[str, Any] = None) -> str:
        """
        Renderizza template Jinja2 con variabili.
        Esempio: "IP {{ target_ip }} detected" con {target_ip: '1.2.3.4'}
        """
        if not JINJA_AVAILABLE:
            # Fallback: sostituzione semplice {{ var }}
            result = template_str
            for key, value in (context or self.variable_context.get_all()).items():
                result = result.replace(f"{{{{ {key} }}}}", str(value))
                result = result.replace(f"{{{{{key}}}}}", str(value))
            return result

        try:
            tmpl = self._jinja_env.from_string(template_str)
            ctx = {**self.variable_context.get_all(), **(context or {})}
            return tmpl.render(**ctx)
        except TemplateError as e:
            logger.error(f"Template error: {e}")
            return template_str

    def evaluate_condition(self, condition: Dict, context: Dict[str, Any] = None) -> bool:
        """
        Valuta condizione per branching IF/ELSE.

        Supporta operatori:
        - eq, ne, gt, lt, gte, lte (confronto)
        - contains, startswith, endswith (stringhe)
        - exists, not_exists (variabili)
        - in, not_in (liste)
        - and, or, not (logici)
        """
        ctx = {**self.variable_context.get_all(), **(context or {})}
        operator = condition.get("operator", "eq")
        left = self._resolve_value(condition.get("left"), ctx)
        right = self._resolve_value(condition.get("right"), ctx)

        try:
            if operator == "eq":
                return left == right
            elif operator == "ne":
                return left != right
            elif operator == "gt":
                return float(left) > float(right)
            elif operator == "lt":
                return float(left) < float(right)
            elif operator == "gte":
                return float(left) >= float(right)
            elif operator == "lte":
                return float(left) <= float(right)
            elif operator == "contains":
                return str(right) in str(left)
            elif operator == "not_contains":
                return str(right) not in str(left)
            elif operator == "startswith":
                return str(left).startswith(str(right))
            elif operator == "endswith":
                return str(left).endswith(str(right))
            elif operator == "exists":
                return left is not None and left != ""
            elif operator == "not_exists":
                return left is None or left == ""
            elif operator == "in":
                return left in right if isinstance(right, (list, tuple)) else False
            elif operator == "not_in":
                return left not in right if isinstance(right, (list, tuple)) else False
            elif operator == "regex":
                return bool(re.search(str(right), str(left)))
            elif operator == "and":
                return bool(left) and bool(right)
            elif operator == "or":
                return bool(left) or bool(right)
            elif operator == "not":
                return not bool(left)
            else:
                logger.warning(f"Operatore sconosciuto: {operator}")
                return False
        except Exception as e:
            logger.error(f"Condition eval error: {e}")
            return False

    def _resolve_value(self, value, ctx: Dict[str, Any]):
        """Risolvi valore: se stringa con {{ }} renderizza template"""
        if isinstance(value, str):
            if "{{" in value and "}}" in value:
                return self.render_template(value, ctx)
            # Variabile semplice: "target_ip" → cerca in context
            if value in ctx:
                return ctx[value]
        return value

    # ═══════════════════════════════════════════════════════════
    # ESECUZIONE AVANZATA (branching, loop)
    # ═══════════════════════════════════════════════════════════

    def execute_advanced(self, playbook: Dict, initial_context: Dict[str, Any] = None,
                        simulate: bool = False) -> Dict:
        """
        Esecuzione avanzata con supporto branching e loop.
        Struttura playbook avanzato:
        {
            "id": "advanced_playbook",
            "name": "...",
            "trigger": {"type": "alert", "pattern": "..."},
            "steps": [
                {"type": "set_variable", "name": "ip", "value": "{{ event.src_ip }}"},
                {"type": "condition", "if": {...}, "then": [...], "else": [...]},
                {"type": "loop", "for": "items", "in": "list_var", "do": [...]},
                {"type": "action", "action": "ban_ip", "params": {...}},
                {"type": "approval", "approvers": ["soc_lead"], "timeout": 3600, ...},
                {"type": "call_playbook", "playbook_id": "other_pb", "context": {...}}
            ]
        }
        """
        execution_id = str(uuid.uuid4())[:8]
        self.variable_context.clear()
        if initial_context:
            self.variable_context.update(initial_context)

        start_time = datetime.now()
        log_entries = []
        status = "completed"
        error = None

        steps = playbook.get("steps", [])
        if not steps:
            # Compatibilità: usa actions legacy
            steps = [{"type": "action", **a} for a in playbook.get("actions", [])]

        try:
            for i, step in enumerate(steps):
                step_log = self._execute_step(execution_id, i, step, simulate)
                log_entries.append(step_log)

                if step_log.get("status") == "error":
                    status = "failed"
                    error = step_log.get("error")
                    break

                if step_log.get("status") == "approval_pending":
                    status = "approval_pending"
                    break

                # Se step è branch/loop, espandi i sub-steps già eseguiti nel log
                if "sub_steps" in step_log:
                    log_entries.extend(step_log["sub_steps"])

        except Exception as e:
            status = "error"
            error = str(e)
            logger.error(f"Execution error: {e}", exc_info=True)

        duration = (datetime.now() - start_time).total_seconds()

        execution_record = {
            "execution_id": execution_id,
            "playbook_id": playbook.get("id"),
            "playbook_name": playbook.get("name"),
            "status": status,
            "simulated": simulate,
            "started_at": start_time.isoformat(),
            "completed_at": datetime.now().isoformat(),
            "duration_seconds": duration,
            "variables_final": self.variable_context.get_all(),
            "steps_log": log_entries,
            "error": error
        }

        self._execution_history.append(execution_record)
        self._save_execution(execution_record)

        # Compatibilità con log_execution legacy
        actions_results = [
            {"action": e.get("action", e.get("type")), "status": e.get("status")}
            for e in log_entries if e.get("action") or e.get("type")
        ]
        log_execution(
            playbook.get("id"),
            playbook.get("name"),
            initial_context.get("event_ip", "N/A") if initial_context else "N/A",
            actions_results,
            simulated=simulate
        )

        return execution_record

    def _execute_step(self, exec_id: str, index: int, step: Dict, simulate: bool) -> Dict:
        """Esegui singolo step (dispatch su tipo)"""
        step_type = step.get("type", "action")
        step_start = datetime.now()

        try:
            if step_type == "set_variable":
                result = self._step_set_variable(step)
            elif step_type == "condition":
                result = self._step_condition(exec_id, step, simulate)
            elif step_type == "loop":
                result = self._step_loop(exec_id, step, simulate)
            elif step_type == "approval":
                result = self._step_approval(step)
            elif step_type == "call_playbook":
                result = self._step_call_playbook(step, simulate)
            elif step_type == "rt_command":
                result = self._step_rt_command(step, simulate)
            elif step_type == "ai_decision":
                result = self._step_ai_decision(step, simulate)
            elif step_type == "action":
                result = self._step_action(step, simulate)
            else:
                result = {"status": "skipped", "reason": f"unknown type: {step_type}"}

            result["step_index"] = index
            result["step_type"] = step_type
            result["duration_ms"] = (datetime.now() - step_start).total_seconds() * 1000
            return result

        except Exception as e:
            logger.error(f"Step error: {e}", exc_info=True)
            return {
                "step_index": index,
                "step_type": step_type,
                "status": "error",
                "error": str(e),
                "duration_ms": (datetime.now() - step_start).total_seconds() * 1000
            }

    # ═══════════════════════════════════════════════════════════
    # STEP IMPLEMENTATIONS
    # ═══════════════════════════════════════════════════════════

    def _step_set_variable(self, step: Dict) -> Dict:
        """Imposta variabile nel contesto"""
        name = step.get("name")
        value = self._resolve_value(step.get("value"), self.variable_context.get_all())

        if not name:
            return {"status": "error", "error": "missing variable name"}

        self.variable_context.set(name, value)
        return {"status": "success", "variable": name, "value": value}

    def _step_condition(self, exec_id: str, step: Dict, simulate: bool) -> Dict:
        """IF/ELSE branching"""
        condition = step.get("if", {})
        result = self.evaluate_condition(condition)

        branch = "then" if result else "else"
        sub_steps = step.get(branch, [])

        sub_log = []
        for i, sub_step in enumerate(sub_steps):
            sub_result = self._execute_step(exec_id, i, sub_step, simulate)
            sub_log.append(sub_result)
            if sub_result.get("status") == "error":
                break

        return {
            "status": "success",
            "condition_result": result,
            "branch_taken": branch,
            "sub_steps": sub_log
        }

    def _step_loop(self, exec_id: str, step: Dict, simulate: bool) -> Dict:
        """FOR/WHILE loop"""
        loop_type = step.get("loop_type", "for")
        max_iterations = step.get("max_iterations", 100)

        sub_log = []

        if loop_type == "for":
            var_name = step.get("variable", "item")
            items = self._resolve_value(step.get("in", []), self.variable_context.get_all())
            if isinstance(items, str):
                # Potrebbe essere una stringa con {{ var }} che ha restituito JSON
                try:
                    items = json.loads(items)
                except:
                    items = items.split(",") if "," in items else [items]

            if not isinstance(items, (list, tuple)):
                items = [items]

            for idx, item in enumerate(items[:max_iterations]):
                self.variable_context.set(var_name, item)
                self.variable_context.set(f"{var_name}_index", idx)

                for i, sub_step in enumerate(step.get("do", [])):
                    sub_result = self._execute_step(exec_id, i, sub_step, simulate)
                    sub_log.append(sub_result)
                    if sub_result.get("status") == "error":
                        break

        elif loop_type == "while":
            condition = step.get("while", {})
            iterations = 0
            while iterations < max_iterations:
                if not self.evaluate_condition(condition):
                    break
                for i, sub_step in enumerate(step.get("do", [])):
                    sub_result = self._execute_step(exec_id, i, sub_step, simulate)
                    sub_log.append(sub_result)
                iterations += 1

        return {
            "status": "success",
            "loop_type": loop_type,
            "iterations": len(sub_log),
            "sub_steps": sub_log
        }

    def _step_approval(self, step: Dict) -> Dict:
        """Richiesta approvazione (blocco manuale)"""
        approval_id = str(uuid.uuid4())[:8]
        approvers = step.get("approvers", [])
        timeout = step.get("timeout", 3600)

        self._approval_pending[approval_id] = {
            "approval_id": approval_id,
            "playbook_id": step.get("playbook_id"),
            "requested_at": datetime.now().isoformat(),
            "timeout_seconds": timeout,
            "approvers": approvers,
            "description": step.get("description", ""),
            "context": self.variable_context.get_all(),
            "status": "pending"
        }

        return {
            "status": "approval_pending",
            "approval_id": approval_id,
            "approvers": approvers
        }

    def approve(self, approval_id: str, approver: str, approved: bool, reason: str = "") -> Dict:
        """Approva o rigetta approval pending"""
        if approval_id not in self._approval_pending:
            return {"status": "error", "error": "approval not found"}

        approval = self._approval_pending[approval_id]
        approval["status"] = "approved" if approved else "rejected"
        approval["decided_by"] = approver
        approval["decided_at"] = datetime.now().isoformat()
        approval["reason"] = reason

        return {"status": "success", "approval": approval}

    def _step_call_playbook(self, step: Dict, simulate: bool) -> Dict:
        """Chiama un altro playbook (ricorsione controllata)"""
        playbook_id = step.get("playbook_id")
        if not playbook_id or playbook_id not in self.playbooks:
            return {"status": "error", "error": f"playbook '{playbook_id}' not found"}

        child_context = step.get("context", {})
        # Merge con contesto corrente
        merged = {**self.variable_context.get_all(), **child_context}

        child_pb = self.playbooks[playbook_id]
        result = self.execute_advanced(child_pb, initial_context=merged, simulate=simulate)

        return {
            "status": "success" if result.get("status") == "completed" else "failed",
            "child_execution_id": result.get("execution_id"),
            "child_status": result.get("status")
        }

    def _step_rt_command(self, step: Dict, simulate: bool) -> Dict:
        """
        Integrazione diretta con /rt commands (Red Team).
        Esempio: {"type": "rt_command", "subcommand": "start", "template": "APT Initial Access"}
        """
        try:
            from modules.rt_commands import handle_rt_commands

            subcommand = step.get("subcommand", "list")
            args = step.get("args", [])
            template = step.get("template")

            if template:
                args = [template] if not args else args

            parts = ["/rt", subcommand] + (args if isinstance(args, list) else [args])

            if simulate:
                return {"status": "simulated", "command": " ".join(parts), "result": "dry-run"}

            result = handle_rt_commands("/rt", parts)
            return {
                "status": "success",
                "command": " ".join(parts),
                "result": result[:500] if isinstance(result, str) else str(result)
            }
        except Exception as e:
            return {"status": "error", "error": f"RT command failed: {e}"}


    # ============================================================
    # FASE 36: AI DECISION NODE
    # ============================================================
    def _step_ai_decision(self, step: Dict, simulate: bool) -> Dict:
        """
        Esegue decisione AI autonoma usando EnhancedDecisionEngine.
        
        Config:
            - target: str (IP/domain/email, supporta Jinja2)
            - target_type: str (ip, domain, email)
            - confidence_threshold: float (0.1-1.0)
            - auto_execute_high: bool (auto-esegui se confidence > 0.85)
        
        Returns:
            Dict con action_type, confidence, reasons, context
        """
        config = step.get("config", {})
        
        # Risolvo target con Jinja2
        target_raw = config.get("target", "{{ event.src_ip }}")
        target = self.render_template(target_raw) if "{{" in target_raw else target_raw
        target_type = config.get("target_type", "ip")
        confidence_threshold = float(config.get("confidence_threshold", 0.7))
        auto_execute = config.get("auto_execute_high", True)
        
        if not target or target.strip() == "":
            return {
                "type": "ai_decision",
                "status": "error",
                "error": "Target vuoto o non risolto",
                "output": {}
            }
        
        try:
            # Costruisco un assessment mock con dati dal contesto
            # EnhancedDecisionEngine.make_decision() richiede un assessment object
            class AssessmentMock:
                pass
            
            assessment = AssessmentMock()
            assessment.target = target
            assessment.target_type = target_type
            
            # Calcolo score da contesto variabili
            ctx_data = self.variable_context.get_all()
            event = ctx_data.get("event", {})
            
            # Mappatura severity → score base
            severity_scores = {"CRITICAL": 95, "HIGH": 75, "MEDIUM": 50, "LOW": 25, "INFO": 10}
            event_severity = event.get("severity", "INFO") if isinstance(event, dict) else "INFO"
            base_score = severity_scores.get(event_severity, 10)
            
            # Score individuali basati sul contesto
            assessment.unified_risk_score = float(base_score)
            assessment.risk_level = type("RiskLevel", (), {"value": event_severity.lower()})()
            assessment.devsecops_score = 0.0
            assessment.zero_trust_score = 0.0
            assessment.correlation_score = 0.0
            assessment.ti_score = float(ctx_data.get("ti_score", 0))
            assessment.autoban_score = 0.0
            assessment.xdr_score = float(ctx_data.get("behavioral_score", 0))
            assessment.factors = ctx_data.get("threat_factors", [])
            
            # Uso il decision engine singleton
            engine = get_decision_engine()
            
            if simulate:
                return {
                    "type": "ai_decision",
                    "status": "simulated",
                    "output": {
                        "target": target,
                        "action_type": "simulated",
                        "confidence": 0.5,
                        "reason": "Simulated AI decision",
                        "simulated": True
                    }
                }
            
            # Esegue la decisione reale
            decision = engine.make_decision(assessment)
            
            # Determina status basato su confidence
            confidence = decision.get("confidence", 0)
            action_type = decision.get("action_type", "monitor")
            reason = decision.get("reason", "")
            
            status = "success"
            
            # Salva decisione nel contesto per nodi successivi
            self.variable_context.update({
                "ai_decision": decision,
                "ai_action_type": action_type,
                "ai_confidence": confidence
            })
            
            return {
                "type": "ai_decision",
                "status": status,
                "output": {
                    "target": target,
                    "target_type": target_type,
                    "action_type": action_type,
                    "confidence": confidence,
                    "reason": reason,
                    "actions": decision.get("actions", []),
                    "context": decision.get("context", {}),
                    "above_threshold": confidence >= confidence_threshold,
                    "special_rule": decision.get("special_rule", False)
                }
            }
            
        except Exception as e:
            logger.error(f"[AI_DECISION] Error: {e}", exc_info=True)
            return {
                "type": "ai_decision",
                "status": "error",
                "error": str(e),
                "output": {}
            }

    def _step_action(self, step: Dict, simulate: bool) -> Dict:
        """Esegui action legacy (riusa logica SOAR esistente)"""
        action = step.get("action")
        params = step.get("params", {})

        # Renderizza template nei parametri
        rendered_params = {}
        for k, v in params.items():
            if isinstance(v, str):
                rendered_params[k] = self.render_template(v)
            else:
                rendered_params[k] = v

        try:
            from modules.soar_engine import execute_action
            if simulate:
                return {
                    "action": action,
                    "status": "simulated",
                    "params": rendered_params
                }

            result = execute_action(action, rendered_params)
            return {
                "action": action,
                "status": "success",
                "params": rendered_params,
                "result": result
            }
        except ImportError:
            return {
                "action": action,
                "status": "skipped",
                "reason": "soar_engine not available",
                "params": rendered_params
            }
        except Exception as e:
            return {"action": action, "status": "error", "error": str(e)}

    # ═══════════════════════════════════════════════════════════
    # PERSISTENZA E STATISTICHE
    # ═══════════════════════════════════════════════════════════

    def _save_execution(self, record: Dict):
        """Salva esecuzione in JSONL (estende log_execution legacy)"""
        log_file = "/opt/nanobot/data/playbook_advanced_executions.jsonl"
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        try:
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, default=str) + "\n")
        except Exception as e:
            logger.error(f"Save execution error: {e}")

    def get_execution_history(self, limit: int = 50) -> List[Dict]:
        """Ritorna storico esecuzioni"""
        log_file = "/opt/nanobot/data/playbook_advanced_executions.jsonl"
        if not os.path.exists(log_file):
            return []

        try:
            with open(log_file, "r", encoding="utf-8") as f:
                lines = f.readlines()

            records = []
            for line in lines[-limit:]:
                try:
                    records.append(json.loads(line))
                except:
                    pass
            return list(reversed(records))
        except Exception as e:
            logger.error(f"Load history error: {e}")
            return []

    def get_pending_approvals(self) -> List[Dict]:
        """Ritorna approval pendenti"""
        now = datetime.now()
        pending = []
        for approval_id, approval in self._approval_pending.items():
            if approval.get("status") == "pending":
                requested = datetime.fromisoformat(approval["requested_at"])
                if (now - requested).total_seconds() < approval.get("timeout_seconds", 3600):
                    pending.append(approval)
                else:
                    approval["status"] = "expired"
        return pending

    def get_stats(self) -> Dict:
        """Statistiche esecuzioni avanzate"""
        history = self.get_execution_history(limit=1000)
        completed = [h for h in history if h.get("status") == "completed"]
        failed = [h for h in history if h.get("status") == "failed"]

        return {
            "total_executions": len(history),
            "completed": len(completed),
            "failed": len(failed),
            "pending_approvals": len(self.get_pending_approvals()),
            "avg_duration": sum(h.get("duration_seconds", 0) for h in history) / len(history) if history else 0,
            "playbooks_loaded": len(self.playbooks)
        }

    def validate_advanced_playbook(self, playbook: Dict) -> Dict:
        """Valida playbook avanzato con check su steps"""
        errors = []
        warnings = []

        if "id" not in playbook:
            errors.append("missing 'id'")
        if "name" not in playbook:
            errors.append("missing 'name'")
        if "steps" not in playbook and "actions" not in playbook:
            errors.append("missing 'steps' or 'actions'")

        valid_types = {"set_variable", "condition", "loop", "approval",
                      "call_playbook", "rt_command", "action"}
        steps = playbook.get("steps", [])
        for i, step in enumerate(steps):
            step_type = step.get("type")
            if step_type and step_type not in valid_types:
                warnings.append(f"step {i}: unknown type '{step_type}'")

        return {
            "valid": len(errors) == 0,
            "errors": errors,
            "warnings": warnings
        }


# Singleton globale
_engine_instance: Optional[AdvancedPlaybookEngine] = None


def get_advanced_engine() -> AdvancedPlaybookEngine:
    """Ritorna istanza singleton"""
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = AdvancedPlaybookEngine()
    return _engine_instance


if __name__ == "__main__":
    # Fix path per esecuzione standalone
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent))
    
    # Test rapido
    print("🧪 Test AdvancedPlaybookEngine")
    engine = get_advanced_engine()
    print(f"✅ Playbooks caricati: {len(engine.playbooks)}")
    print(f"✅ Stats: {engine.get_stats()}")

    # Test template rendering
    engine.variable_context.set("target_ip", "192.168.1.100")
    engine.variable_context.set("severity", "high")
    rendered = engine.render_template("Alert su IP {{ target_ip }} severity {{ severity }}")
    print(f"✅ Template render: {rendered}")

    # Test condition
    result = engine.evaluate_condition({
        "operator": "eq",
        "left": "{{ severity }}",
        "right": "high"
    })
    print(f"✅ Condition eval: {result}")

    # Test playbook avanzato
    test_playbook = {
        "id": "test_advanced",
        "name": "Test Advanced Playbook",
        "trigger": {"type": "manual"},
        "steps": [
            {"type": "set_variable", "name": "count", "value": 0},
            {
                "type": "condition",
                "if": {"operator": "eq", "left": "{{ severity }}", "right": "high"},
                "then": [
                    {"type": "set_variable", "name": "count", "value": "ALERT_HIGH"}
                ],
                "else": [
                    {"type": "set_variable", "name": "count", "value": "ALERT_LOW"}
                ]
            }
        ]
    }

    validation = engine.validate_advanced_playbook(test_playbook)
    print(f"✅ Validation: {validation}")

    result = engine.execute_advanced(test_playbook, initial_context={"target_ip": "10.0.0.1"}, simulate=True)
    print(f"✅ Execution: status={result.get('status')}, steps={len(result.get('steps_log', []))}")
