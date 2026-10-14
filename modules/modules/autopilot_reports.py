"""
AI Autopilot v2 - Report Generators (FASE 31 - Reportistica)

Generatori di report in vari formati:
- PDF: documenti umani leggibili (Decision, Playbook, Execution)
- JSON: dati strutturati per SIEM/Grafana/ELK
- CSV: dati tabellari per Excel/Splunk/Kibana

Author: Nanobot Team
Version: 1.0.0
"""

import os
import io
import json
import csv
import sqlite3
import logging
from datetime import datetime
from typing import Optional, Dict, List, Any

from fpdf import FPDF

logger = logging.getLogger("autopilot.reports")

# ============================================================
# PDF REPORT CLASS (usando fpdf2)
# ============================================================

class AutopilotPDF(FPDF):
    """PDF customizzato per report Autopilot"""
    
    # Font TTF candidates per supporto Unicode
    FONT_CANDIDATES = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/DejaVuSans.ttf",
    ]
    
    def __init__(self, title: str = "Autopilot Report"):
        super().__init__()
        self.title = title
        self.set_auto_page_break(auto=True, margin=15)
        
        # Ricerca robusta font Unicode
        self.DEFAULT_FONT = "Helvetica"  # fallback sicuro
        self.unicode_supported = False
        
        # Prova a caricare font TTF dalla lista di candidates
        regular_font = None
        bold_font = None
        for path in self.FONT_CANDIDATES:
            try:
                if os.path.exists(path):
                    if "Bold" in path and bold_font is None:
                        bold_font = path
                    elif regular_font is None:
                        regular_font = path
            except:
                pass
        
        # Se troviamo almeno un font regular, caricalo
        if regular_font:
            try:
                self.add_font("Unicode", "", regular_font, uni=True)
                if bold_font:
                    self.add_font("Unicode", "B", bold_font, uni=True)
                self.DEFAULT_FONT = "Unicode"
                self.unicode_supported = True
            except Exception:
                # Fallback se caricamento fallisce
                self.DEFAULT_FONT = "Helvetica"
                self.unicode_supported = False
    
    def _clean_text(self, text: str) -> str:
        """Rimuove emoji e caratteri non supportati se font non Unicode"""
        if not text:
            return ""
        if self.unicode_supported:
            return str(text)
        # Rimuovi emoji e caratteri non-ASCII
        try:
            return str(text).encode('ascii', 'ignore').decode('ascii')
        except:
            return str(text)
    
    def header(self):
        self.set_font(self.DEFAULT_FONT, 'B', 16)
        self.set_text_color(0, 212, 255)
        header_text = self._clean_text(f"🤖 {self.title}")
        self.cell(0, 10, header_text, new_x="LMARGIN", new_y="NEXT", align='C')
        self.set_font(self.DEFAULT_FONT, '', 9)
        self.set_text_color(100, 100, 100)
        self.cell(0, 5, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - Nanobot SOC", 
                  new_x="LMARGIN", new_y="NEXT", align='C')
        self.ln(5)
    
    def footer(self):
        self.set_y(-15)
        self.set_font(self.DEFAULT_FONT, '', 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f"Page {self.page_no()}/{{nb}}", align='C')
    
    def section_title(self, title: str):
        self.set_font(self.DEFAULT_FONT, 'B', 12)
        self.set_text_color(0, 212, 255)
        self.cell(0, 8, self._clean_text(title), new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(0, 212, 255)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(2)
        self.set_text_color(0, 0, 0)
    
    def add_field(self, label: str, value: Any, bold: bool = False):
        self.set_font(self.DEFAULT_FONT, 'B' if bold else '', 10)
        self.set_text_color(80, 80, 80)
        self.cell(50, 6, self._clean_text(f"{label}:"), new_x="END")
        self.set_font(self.DEFAULT_FONT, '', 10)
        self.set_text_color(0, 0, 0)
        self.cell(0, 6, self._clean_text(str(value)), new_x="LMARGIN", new_y="NEXT")
    
    def add_bullet(self, text: str):
        self.set_font(self.DEFAULT_FONT, '', 10)
        bullet = self._clean_text("•") or "-"
        self.cell(10, 6, bullet, new_x="END")
        self.multi_cell(0, 6, self._clean_text(str(text)))


def generate_decision_pdf(decision_id: str, db_path: str = None) -> bytes:
    """Genera PDF report per una decisione specifica"""
    if db_path is None:
        db_path = '/opt/nanobot/data/autopilot.db'
    
    try:
        with sqlite3.connect(db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT * FROM autopilot_decisions WHERE decision_id = ?
            """, (decision_id,))
            row = cursor.fetchone()
            
            if not row:
                raise ValueError(f"Decision {decision_id} not found")
            
            decision = dict(row)
            
            # Crea PDF
            pdf = AutopilotPDF("Decision Report")
            pdf.add_page()
            
            # Header section
            pdf.section_title("Decision Summary")
            pdf.add_field("Decision ID", decision['decision_id'])
            pdf.add_field("Target", decision['target'])
            pdf.add_field("Target Type", decision['target_type'])
            pdf.add_field("Action Type", decision['action_type'].upper(), bold=True)
            pdf.add_field("Risk Score", f"{decision['risk_score']:.1f}/100")
            pdf.add_field("Risk Level", decision['risk_level'].upper(), bold=True)
            pdf.add_field("Confidence", f"{decision['confidence'] * 100:.0f}%")
            pdf.add_field("Executed", "✅ Yes" if decision['executed'] else "⏸ Pending")
            pdf.add_field("Timestamp", decision['timestamp'])
            pdf.ln(5)
            
            # Reason section
            pdf.section_title("Reason")
            pdf.set_font(pdf.DEFAULT_FONT, '', 10)
            pdf.multi_cell(0, 6, pdf._clean_text(decision['reason'] or 'N/A'))
            pdf.ln(5)
            
            # Actions section
            pdf.section_title("Actions")
            try:
                actions = json.loads(decision['actions']) if decision['actions'] else []
                if actions:
                    for i, action in enumerate(actions, 1):
                        pdf.add_field(f"Action {i}", f"[{action.get('module', 'N/A')}] {action.get('action', 'unknown')}")
                        if action.get('description'):
                            pdf.add_bullet(action['description'])
                else:
                    pdf.add_field("Actions", "No actions planned")
            except:
                pdf.add_field("Actions", "Unable to parse")
            
            # Footer
            pdf.ln(10)
            pdf.set_font(pdf.DEFAULT_FONT, '', 8)
            pdf.set_text_color(128, 128, 128)
            pdf.multi_cell(0, 5, 
                "This report was automatically generated by AI Autopilot v2.\n"
                "For more information visit: http://localhost:8000/autopilot"
            )
            
            # Ritorna bytes
            return pdf.output()
    
    except Exception as e:
        logger.error(f"[REPORTS] Decision PDF error: {e}")
        raise


def generate_playbook_pdf(playbook_id: str, db_path: str = None) -> bytes:
    """Genera PDF report per un playbook"""
    if db_path is None:
        db_path = '/opt/nanobot/data/autopilot.db'
    
    try:
        with sqlite3.connect(db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT * FROM autopilot_playbooks WHERE playbook_id = ?
            """, (playbook_id,))
            row = cursor.fetchone()
            
            if not row:
                raise ValueError(f"Playbook {playbook_id} not found")
            
            playbook = dict(row)
            steps = json.loads(playbook['steps']) if playbook['steps'] else []
            
            # Crea PDF
            pdf = AutopilotPDF("Playbook Report")
            pdf.add_page()
            
            # Header
            pdf.section_title("Playbook Overview")
            pdf.add_field("Playbook ID", playbook['playbook_id'])
            pdf.add_field("Scenario", playbook['scenario'].replace('_', ' ').title(), bold=True)
            pdf.add_field("Target", playbook['target'])
            pdf.add_field("Created", playbook['created_at'])
            pdf.add_field("Total Steps", str(len(steps)))
            pdf.add_field("Estimated Duration", f"{len(steps) * 5} minutes")
            pdf.ln(3)
            
            # Description
            if playbook.get('description'):
                pdf.section_title("Description")
                pdf.set_font(pdf.DEFAULT_FONT, '', 10)
                pdf.multi_cell(0, 6, pdf._clean_text(playbook['description']))
                pdf.ln(3)
            
            # Steps
            pdf.section_title(f"🎬 Steps ({len(steps)})")
            for step in steps:
                pdf.set_font(pdf.DEFAULT_FONT, 'B', 11)
                pdf.set_text_color(0, 212, 255)
                pdf.cell(0, 7, f"Step {step.get('order', '?')}: [{step.get('module', 'N/A')}] {step.get('action', 'unknown')}", 
                        new_x="LMARGIN", new_y="NEXT")
                pdf.set_font(pdf.DEFAULT_FONT, '', 10)
                pdf.set_text_color(0, 0, 0)
                if step.get('description'):
                    pdf.set_x(15)
                    pdf.multi_cell(0, 5, step['description'])
                
                if step.get('parameters'):
                    pdf.set_x(15)
                    pdf.set_font(pdf.DEFAULT_FONT, '', 9)
                    pdf.set_text_color(100, 100, 100)
                    params_clean = {k: v for k, v in step['parameters'].items() if not k.startswith('_')}
                    if params_clean:
                        pdf.cell(0, 5, f"Parameters: {json.dumps(params_clean, default=str)[:150]}", 
                                new_x="LMARGIN", new_y="NEXT")
                pdf.ln(2)
            
            # Metadata
            if playbook.get('metadata'):
                try:
                    meta = json.loads(playbook['metadata'])
                    pdf.section_title("Metadata")
                    pdf.set_font(pdf.DEFAULT_FONT, '', 9)
                    pdf.multi_cell(0, 5, json.dumps(meta, indent=2, default=str))
                except:
                    pass
            
            return pdf.output()
    
    except Exception as e:
        logger.error(f"[REPORTS] Playbook PDF error: {e}")
        raise


def generate_execution_pdf(decision_id: str, db_path: str = None) -> bytes:
    """Genera PDF report per un execution report"""
    if db_path is None:
        db_path = '/opt/nanobot/data/autopilot.db'
    
    try:
        with sqlite3.connect(db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT * FROM autopilot_execution_reports WHERE decision_id = ?
            """, (decision_id,))
            row = cursor.fetchone()
            
            if not row:
                raise ValueError(f"Execution report for {decision_id} not found")
            
            report = dict(row)
            results = json.loads(report['results']) if report['results'] else []
            
            # Crea PDF
            pdf = AutopilotPDF("Execution Report")
            pdf.add_page()
            
            # Header
            pdf.section_title("Execution Summary")
            pdf.add_field("Decision ID", report['decision_id'])
            pdf.add_field("Target", report['target'])
            pdf.add_field("Started", report['started_at'])
            pdf.add_field("Completed", report['completed_at'])
            pdf.add_field("Total Actions", str(report['total_actions']))
            pdf.add_field("Successful", f"✅ {report['successful']}", bold=True)
            pdf.add_field("Failed", f"❌ {report['failed']}")
            
            success_rate = (report['successful'] / report['total_actions'] * 100) if report['total_actions'] > 0 else 0
            pdf.add_field("Success Rate", f"{success_rate:.1f}%")
            pdf.ln(3)
            
            # Results dettagliati
            pdf.section_title(f"Action Results ({len(results)})")
            for result in results:
                status_emoji = "[OK]" if result.get('success') else "[FAIL]"
                pdf.set_font(pdf.DEFAULT_FONT, 'B', 11)
                pdf.set_text_color(0, 200, 0) if result.get('success') else pdf.set_text_color(255, 50, 50)
                pdf.cell(0, 7, f"{status_emoji} {result.get('action', 'unknown').upper()} [{result.get('module', 'N/A')}]", 
                        new_x="LMARGIN", new_y="NEXT")
                pdf.set_text_color(0, 0, 0)
                pdf.set_font(pdf.DEFAULT_FONT, '', 10)
                pdf.set_x(15)
                pdf.multi_cell(0, 5, pdf._clean_text(result.get('message', 'No message')))
                
                if result.get('details'):
                    pdf.set_x(15)
                    pdf.set_font(pdf.DEFAULT_FONT, '', 8)
                    pdf.set_text_color(100, 100, 100)
                    try:
                        details_str = json.dumps(result['details'], default=str)[:200]
                        pdf.cell(0, 5, f"Details: {details_str}", new_x="LMARGIN", new_y="NEXT")
                    except:
                        pass
                pdf.ln(2)
            
            return pdf.output()
    
    except Exception as e:
        logger.error(f"[REPORTS] Execution PDF error: {e}")
        raise


# ============================================================
# JSON EXPORTERS
# ============================================================

def export_stats_json(db_path: str = None) -> Dict:
    """Esporta statistiche aggregate in formato JSON"""
    if db_path is None:
        db_path = '/opt/nanobot/data/autopilot.db'
    
    try:
        with sqlite3.connect(db_path) as conn:
            # Decision stats
            cursor = conn.execute("""
                SELECT 
                    COUNT(*) as total_decisions,
                    SUM(CASE WHEN executed = 1 THEN 1 ELSE 0 END) as executed_decisions,
                    AVG(risk_score) as avg_risk_score
                FROM autopilot_decisions
            """)
            totals = cursor.fetchone()
            
            # 24h stats
            cursor = conn.execute("""
                SELECT COUNT(*) FROM autopilot_decisions
                WHERE timestamp > datetime('now', '-24 hours')
            """)
            last_24h = cursor.fetchone()[0]
            
            # Risk distribution
            risk_dist = {}
            cursor = conn.execute("""
                SELECT risk_level, COUNT(*) 
                FROM autopilot_decisions
                WHERE timestamp > datetime('now', '-24 hours')
                GROUP BY risk_level
            """)
            for level, count in cursor.fetchall():
                risk_dist[level] = count
            
            # Action distribution
            action_dist = {}
            cursor = conn.execute("""
                SELECT action_type, COUNT(*) 
                FROM autopilot_decisions
                WHERE timestamp > datetime('now', '-24 hours')
                GROUP BY action_type
            """)
            for action, count in cursor.fetchall():
                action_dist[action] = count
            
            # Playbooks stats
            cursor = conn.execute("SELECT COUNT(*) FROM autopilot_playbooks")
            total_playbooks = cursor.fetchone()[0]
            
            # Execution stats
            cursor = conn.execute("""
                SELECT 
                    COUNT(*) as total_exec,
                    SUM(successful) as total_successful,
                    SUM(failed) as total_failed
                FROM autopilot_execution_reports
            """)
            exec_stats = cursor.fetchone()
            
            return {
                "timestamp": datetime.now().isoformat(),
                "version": "1.0.0",
                "stats": {
                    "total_decisions": totals[0] or 0,
                    "executed_decisions": totals[1] or 0,
                    "avg_risk_score": round(totals[2] or 0, 2),
                    "success_rate": round((totals[1] / totals[0] * 100) if totals[0] else 0, 2)
                },
                "last_24h": {
                    "decisions": last_24h,
                    "risk_distribution": risk_dist,
                    "action_distribution": action_dist
                },
                "playbooks": {
                    "total_generated": total_playbooks
                },
                "executions": {
                    "total": exec_stats[0] or 0,
                    "successful_actions": exec_stats[1] or 0,
                    "failed_actions": exec_stats[2] or 0
                }
            }
    
    except Exception as e:
        logger.error(f"[REPORTS] Stats JSON error: {e}")
        return {"error": str(e)}


def export_history_json(hours: int = 24, db_path: str = None) -> List[Dict]:
    """Esporta history decisioni in JSON"""
    if db_path is None:
        db_path = '/opt/nanobot/data/autopilot.db'
    
    try:
        with sqlite3.connect(db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT decision_id, target, target_type, action_type,
                       risk_score, risk_level, confidence, reason, 
                       executed, timestamp
                FROM autopilot_decisions
                WHERE timestamp > datetime('now', ? || ' hours')
                ORDER BY timestamp DESC
            """, (f"-{hours}",))
            
            decisions = [dict(row) for row in cursor.fetchall()]
            
            return {
                "timestamp": datetime.now().isoformat(),
                "period_hours": hours,
                "total": len(decisions),
                "decisions": decisions
            }
    
    except Exception as e:
        logger.error(f"[REPORTS] History JSON error: {e}")
        return {"error": str(e)}


def export_playbooks_json(hours: int = 24, db_path: str = None) -> Dict:
    """Esporta playbook delle ultime N ore"""
    if db_path is None:
        db_path = '/opt/nanobot/data/autopilot.db'
    
    try:
        with sqlite3.connect(db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT playbook_id, scenario, target, title, description,
                       steps, metadata, created_at
                FROM autopilot_playbooks
                WHERE created_at > datetime('now', ? || ' hours')
                ORDER BY created_at DESC
            """, (f"-{hours}",))
            
            playbooks = []
            for row in cursor.fetchall():
                pb = dict(row)
                try:
                    pb['steps_parsed'] = json.loads(pb['steps'])
                    pb['metadata_parsed'] = json.loads(pb['metadata']) if pb['metadata'] else {}
                except:
                    pb['steps_parsed'] = []
                    pb['metadata_parsed'] = {}
                del pb['steps']
                del pb['metadata']
                playbooks.append(pb)
            
            return {
                "timestamp": datetime.now().isoformat(),
                "period_hours": hours,
                "total": len(playbooks),
                "playbooks": playbooks
            }
    
    except Exception as e:
        logger.error(f"[REPORTS] Playbooks JSON error: {e}")
        return {"error": str(e)}


def export_executions_json(hours: int = 24, db_path: str = None) -> Dict:
    """Esporta execution reports delle ultime N ore"""
    if db_path is None:
        db_path = '/opt/nanobot/data/autopilot.db'
    
    try:
        with sqlite3.connect(db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT decision_id, target, total_actions, successful, failed,
                       results, started_at, completed_at
                FROM autopilot_execution_reports
                WHERE completed_at > datetime('now', ? || ' hours')
                ORDER BY completed_at DESC
            """, (f"-{hours}",))
            
            reports = []
            for row in cursor.fetchall():
                rep = dict(row)
                try:
                    rep['results_parsed'] = json.loads(rep['results'])
                except:
                    rep['results_parsed'] = []
                del rep['results']
                reports.append(rep)
            
            return {
                "timestamp": datetime.now().isoformat(),
                "period_hours": hours,
                "total": len(reports),
                "executions": reports
            }
    
    except Exception as e:
        logger.error(f"[REPORTS] Executions JSON error: {e}")
        return {"error": str(e)}


# ============================================================
# CSV EXPORTER
# ============================================================

def export_history_csv(hours: int = 24, db_path: str = None) -> str:
    """Esporta history decisioni in formato CSV"""
    if db_path is None:
        db_path = '/opt/nanobot/data/autopilot.db'
    
    try:
        with sqlite3.connect(db_path) as conn:
            cursor = conn.execute("""
                SELECT decision_id, target, target_type, action_type,
                       risk_score, risk_level, confidence, reason, 
                       executed, timestamp
                FROM autopilot_decisions
                WHERE timestamp > datetime('now', ? || ' hours')
                ORDER BY timestamp DESC
            """, (f"-{hours}",))
            
            rows = cursor.fetchall()
            
            # Scrivi CSV in memoria
            output = io.StringIO()
            writer = csv.writer(output)
            
            # Header
            writer.writerow([
                'decision_id', 'target', 'target_type', 'action_type',
                'risk_score', 'risk_level', 'confidence', 'reason',
                'executed', 'timestamp'
            ])
            
            # Dati
            for row in rows:
                writer.writerow(row)
            
            return output.getvalue()
    
    except Exception as e:
        logger.error(f"[REPORTS] CSV export error: {e}")
        return f"# Error: {e}\n"
