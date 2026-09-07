"""
Unified Report Generator - FASE 39 STEP 1
Aggrega dati da tutte le capability FASE 38 in report consolidati.

Report Types:
- Daily (24h): panoramica giornaliera
- Weekly (7d): trend settimanale  
- Monthly (30d): report CISO/mensile

Data Sources:
- ai_anomaly_history.json (anomaly scores)
- feedback_learnings (adaptive learning)
- threat_indicators (beaconing, MITRE)
- daily_report.py (bans, playbooks)
- compliance.db (audit trail)
"""
import json
import sqlite3
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
from collections import Counter, defaultdict

logger = logging.getLogger(__name__)

DATA_DIR = Path("/opt/nanobot/data")
DB_SOC = DATA_DIR / "nanobot_soc.db"
DB_COMPLIANCE = Path("/opt/nanobot/data/compliance.db")
ANOMALY_HISTORY = DATA_DIR / "ai_anomaly_history.json"


# ═══════════════════════════════════════════════════════════════
# DATA CLASSES
# ═══════════════════════════════════════════════════════════════

@dataclass
class AnomalyStats:
    total_events: int
    avg_score: float
    max_score: float
    level_distribution: Dict[str, int]
    top_hours: List[tuple]  # (hour, count)
    context_aware_reductions: int  # quante volte context ha ridotto score


@dataclass
class AdaptiveLearningStats:
    total_feedback: int
    unique_ips: int
    avg_reduction: float
    new_feedback_period: int  # nel periodo
    decay_expiring: int  # in scadenza


@dataclass
class BeaconingStats:
    total_detections: int
    unique_sources: int
    avg_confidence: float
    mitre_techniques: List[str]


@dataclass
class MITREStats:
    observed_techniques: List[str]
    observed_tactics: List[str]
    predictions: List[Dict]
    progression_phase: int


@dataclass
class ComplianceStats:
    gdpr_score: float
    iso_27001_score: float
    audit_events: int
    controls_assessed: int


@dataclass
class UnifiedReport:
    report_type: str  # daily/weekly/monthly
    period_start: str
    period_end: str
    generated_at: str
    anomaly: Dict
    adaptive_learning: Dict
    beaconing: Dict
    mitre: Dict
    compliance: Dict
    executive_summary: str
    recommendations: List[str]


# ═══════════════════════════════════════════════════════════════
# MAIN CLASS
# ═══════════════════════════════════════════════════════════════

class UnifiedReportGenerator:
    """Generatore report unificati FASE 38"""
    
    def __init__(self):
        self.data_dir = DATA_DIR
    
    # ─────────────────────────────────────────────────────────
    # PUBLIC API
    # ─────────────────────────────────────────────────────────
    
    def generate_daily(self, date: Optional[datetime] = None) -> Dict:
        """Genera report giornaliero (24h)"""
        if date is None:
            date = datetime.now()
        
        end = date.replace(hour=23, minute=59, second=59)
        start = end - timedelta(days=1)
        
        return self._generate_report(
            report_type="daily",
            start=start,
            end=end,
            granularity="hour"
        )
    
    def generate_weekly(self, end_date: Optional[datetime] = None) -> Dict:
        """Genera report settimanale (7 giorni)"""
        if end_date is None:
            end_date = datetime.now()
        
        end = end_date.replace(hour=23, minute=59, second=59)
        start = end - timedelta(days=7)
        
        return self._generate_report(
            report_type="weekly",
            start=start,
            end=end,
            granularity="day"
        )
    
    def generate_monthly(self, year_month: Optional[str] = None) -> Dict:
        """
        Genera report mensile (30 giorni o mese specifico)
        year_month: "2026-09" o None per ultimi 30 giorni
        """
        if year_month:
            try:
                year, month = map(int, year_month.split('-'))
                start = datetime(year, month, 1)
                if month == 12:
                    end = datetime(year + 1, 1, 1) - timedelta(seconds=1)
                else:
                    end = datetime(year, month + 1, 1) - timedelta(seconds=1)
            except:
                end = datetime.now()
                start = end - timedelta(days=30)
        else:
            end = datetime.now()
            start = end - timedelta(days=30)
        
        return self._generate_report(
            report_type="monthly",
            start=start,
            end=end,
            granularity="day"
        )
    
    # ─────────────────────────────────────────────────────────
    # CORE GENERATION
    # ─────────────────────────────────────────────────────────
    
    def _generate_report(self, report_type: str, start: datetime, 
                        end: datetime, granularity: str) -> Dict:
        """Core report generation"""
        
        # Aggrega dati da tutti i sources
        anomaly = self._collect_anomaly_stats(start, end)
        adaptive = self._collect_adaptive_stats(start, end)
        beaconing = self._collect_beaconing_stats(start, end)
        mitre = self._collect_mitre_stats(start, end)
        compliance = self._collect_compliance_stats(start, end)
        
        # Genera executive summary
        summary = self._generate_executive_summary(
            report_type, anomaly, adaptive, beaconing, mitre, compliance
        )
        
        # Genera raccomandazioni
        recommendations = self._generate_recommendations(
            anomaly, adaptive, beaconing, mitre, compliance
        )
        
        return {
            "report_type": report_type,
            "period_start": start.isoformat(),
            "period_end": end.isoformat(),
            "generated_at": datetime.now().isoformat(),
            "granularity": granularity,
            "anomaly": anomaly,
            "adaptive_learning": adaptive,
            "beaconing": beaconing,
            "mitre": mitre,
            "compliance": compliance,
            "executive_summary": summary,
            "recommendations": recommendations,
            "metadata": {
                "fase_38_capabilities": [
                    "Context-Aware Scoring",
                    "Adaptive Learning",
                    "Telegram Feedback Loop",
                    "Beaconing Detection (C2)",
                    "MITRE ATT&CK Predictor",
                    "AI/ML Overview Dashboard"
                ],
                "version": "1.0"
            }
        }
    
    # ─────────────────────────────────────────────────────────
    # DATA COLLECTORS
    # ─────────────────────────────────────────────────────────
    
    def _collect_anomaly_stats(self, start: datetime, end: datetime) -> Dict:
        """Raccoglie statistiche anomaly dal file history"""
        try:
            if not ANOMALY_HISTORY.exists():
                return self._empty_anomaly()
            
            with open(ANOMALY_HISTORY, 'r') as f:
                history = json.load(f)
            
            # Filtra per periodo
            filtered = []
            for rec in history:
                try:
                    ts = datetime.fromisoformat(rec['timestamp'])
                    if start <= ts <= end:
                        filtered.append(rec)
                except:
                    continue
            
            if not filtered:
                return self._empty_anomaly()
            
            # Calcola statistiche
            scores = [r.get('score', 0) for r in filtered]
            levels = Counter(r.get('level', 'LOW') for r in filtered)
            
            # Top ore (pattern temporale)
            hours = Counter()
            for r in filtered:
                try:
                    h = datetime.fromisoformat(r['timestamp']).hour
                    hours[h] += 1
                except:
                    pass
            top_hours = hours.most_common(5)
            
            # Context-aware reductions
            reductions = sum(1 for r in filtered 
                           if r.get('context', {}).get('weight', 1.0) < 1.0)
            
            return {
                "total_events": len(filtered),
                "avg_score": round(sum(scores) / len(scores), 1),
                "max_score": max(scores),
                "min_score": min(scores),
                "level_distribution": dict(levels),
                "top_hours": top_hours,
                "context_aware_reductions": reductions,
                "context_effectiveness": round(reductions / len(filtered) * 100, 1) if filtered else 0
            }
            
        except Exception as e:
            logger.error(f"Errore collect anomaly: {e}")
            return self._empty_anomaly()
    
    def _collect_adaptive_stats(self, start: datetime, end: datetime) -> Dict:
        """Raccoglie statistiche adaptive learning"""
        try:
            conn = sqlite3.connect(DB_SOC)
            cursor = conn.cursor()
            
            # Totale feedback attivi
            cursor.execute("""
                SELECT COUNT(*), COUNT(DISTINCT ip), AVG(weight_reduction)
                FROM feedback_learnings WHERE active = 1
            """)
            total, unique, avg_red = cursor.fetchone()
            
            # Nuovi feedback nel periodo
            cursor.execute("""
                SELECT COUNT(*) FROM feedback_learnings
                WHERE cancelled_at BETWEEN ? AND ?
            """, (start.isoformat(), end.isoformat()))
            new_feedback = cursor.fetchone()[0]
            
            # In scadenza (prossimi 7 giorni)
            soon_expire = datetime.now() + timedelta(days=7)
            cursor.execute("""
                SELECT COUNT(*) FROM feedback_learnings
                WHERE active = 1 
                AND datetime(cancelled_at, '+' || decay_days || ' days') < ?
            """, (soon_expire.isoformat(),))
            expiring = cursor.fetchone()[0]
            
            conn.close()
            
            return {
                "total_feedback": total or 0,
                "unique_ips": unique or 0,
                "avg_reduction": round(avg_red * 100, 1) if avg_red else 0,
                "new_feedback_period": new_feedback,
                "decay_expiring_7d": expiring,
                "learning_active": (total or 0) > 0
            }
            
        except Exception as e:
            logger.error(f"Errore collect adaptive: {e}")
            return {
                "total_feedback": 0, "unique_ips": 0,
                "avg_reduction": 0, "new_feedback_period": 0,
                "decay_expiring_7d": 0, "learning_active": False
            }
    
    def _collect_beaconing_stats(self, start: datetime, end: datetime) -> Dict:
        """Raccoglie statistiche beaconing da threat_indicators"""
        try:
            conn = sqlite3.connect(DB_SOC)
            cursor = conn.cursor()
            
            # Tabella esiste?
            cursor.execute("""
                SELECT name FROM sqlite_master 
                WHERE type='table' AND name='threat_indicators'
            """)
            if not cursor.fetchone():
                conn.close()
                return self._empty_beaconing()
            
            cursor.execute("""
                SELECT ip, confidence, mitre_techniques
                FROM threat_indicators
                WHERE type = 'c2_beaconing'
                AND detected_at BETWEEN ? AND ?
            """, (start.isoformat(), end.isoformat()))
            
            rows = cursor.fetchall()
            conn.close()
            
            if not rows:
                return self._empty_beaconing()
            
            unique_sources = set(r[0] for r in rows)
            confidences = [r[1] for r in rows]
            
            # Aggrega tecniche MITRE
            techniques = set()
            for r in rows:
                if r[2]:
                    try:
                        techs = json.loads(r[2]) if isinstance(r[2], str) else r[2]
                        techniques.update(techs)
                    except:
                        pass
            
            return {
                "total_detections": len(rows),
                "unique_sources": len(unique_sources),
                "avg_confidence": round(sum(confidences) / len(confidences), 1),
                "max_confidence": max(confidences),
                "mitre_techniques": list(techniques),
                "c2_detected": len(rows) > 0
            }
            
        except Exception as e:
            logger.error(f"Errore collect beaconing: {e}")
            return self._empty_beaconing()
    
    def _collect_mitre_stats(self, start: datetime, end: datetime) -> Dict:
        """Raccoglie statistiche MITRE Predictor"""
        try:
            from modules.threat_tracking_helper import get_observed_mitre_techniques
            from modules.mitre_predictor import predict_from_techniques, analyze_attack_progression, technique_to_tactic
            
            # Calcola ore del periodo
            hours = max(24, int((end - start).total_seconds() / 3600))
            techniques = get_observed_mitre_techniques(hours=hours)
            
            if not techniques:
                return {
                    "observed_techniques": [],
                    "observed_tactics": [],
                    "predictions": [],
                    "progression_phase": 0,
                    "phase_info": "Nessuna attività MITRE rilevata"
                }
            
            predictions = predict_from_techniques(techniques, top_n=5)
            tactics = list(set([t for t in [technique_to_tactic(tech) for tech in techniques] if t]))
            progression = analyze_attack_progression(tactics)
            
            return {
                "observed_techniques": techniques,
                "observed_tactics": tactics,
                "predictions": predictions,
                "progression_phase": progression.get('current_phase', 0),
                "phase_info": f"Fase {progression.get('current_phase', 0)}/9 attack chain",
                "attack_maturity": "early" if progression.get('current_phase', 0) <= 3 else
                                  "mid" if progression.get('current_phase', 0) <= 6 else "late"
            }
            
        except Exception as e:
            logger.error(f"Errore collect MITRE: {e}")
            return {
                "observed_techniques": [], "observed_tactics": [],
                "predictions": [], "progression_phase": 0,
                "phase_info": "Errore raccolta dati"
            }
    
    def _collect_compliance_stats(self, start: datetime, end: datetime) -> Dict:
        """Raccoglie statistiche compliance"""
        try:
            if not DB_COMPLIANCE.exists():
                return self._empty_compliance()
            
            conn = sqlite3.connect(DB_COMPLIANCE)
            cursor = conn.cursor()
            
            # Audit events nel periodo
            cursor.execute("""
                SELECT COUNT(*) FROM audit_events
                WHERE timestamp BETWEEN ? AND ?
            """, (start.isoformat(), end.isoformat()))
            audit_events = cursor.fetchone()[0]
            
            # Controls assessed
            cursor.execute("""
                SELECT COUNT(*), AVG(
                    CASE WHEN status = 'COMPLIANT' THEN 100 
                         WHEN status = 'PARTIAL' THEN 50 
                         ELSE 0 END
                )
                FROM compliance_controls
                WHERE last_assessed IS NOT NULL
            """)
            controls_row = cursor.fetchone()
            controls_assessed = controls_row[0] or 0
            compliance_score = controls_row[1] or 0
            
            # GDPR specific
            cursor.execute("""
                SELECT AVG(
                    CASE WHEN status = 'COMPLIANT' THEN 100 
                         WHEN status = 'PARTIAL' THEN 50 
                         ELSE 0 END
                )
                FROM compliance_controls
                WHERE framework = 'GDPR'
            """)
            gdpr_score = cursor.fetchone()[0] or 0
            
            # ISO 27001 specific
            cursor.execute("""
                SELECT AVG(
                    CASE WHEN status = 'COMPLIANT' THEN 100 
                         WHEN status = 'PARTIAL' THEN 50 
                         ELSE 0 END
                )
                FROM compliance_controls
                WHERE framework LIKE '%27001%'
            """)
            iso_score = cursor.fetchone()[0] or 0
            
            conn.close()
            
            return {
                "audit_events": audit_events,
                "controls_assessed": controls_assessed,
                "overall_compliance": round(compliance_score, 1),
                "gdpr_score": round(gdpr_score, 1),
                "iso_27001_score": round(iso_score, 1)
            }
            
        except Exception as e:
            logger.error(f"Errore collect compliance: {e}")
            return self._empty_compliance()
    
    # ─────────────────────────────────────────────────────────
    # HELPERS
    # ─────────────────────────────────────────────────────────
    
    def _empty_anomaly(self):
        return {"total_events": 0, "avg_score": 0, "max_score": 0, "min_score": 0,
                "level_distribution": {}, "top_hours": [],
                "context_aware_reductions": 0, "context_effectiveness": 0}
    
    def _empty_beaconing(self):
        return {"total_detections": 0, "unique_sources": 0, "avg_confidence": 0,
                "max_confidence": 0, "mitre_techniques": [], "c2_detected": False}
    
    def _empty_compliance(self):
        return {"audit_events": 0, "controls_assessed": 0, "overall_compliance": 0,
                "gdpr_score": 0, "iso_27001_score": 0}
    
    def _generate_executive_summary(self, report_type, anomaly, adaptive, 
                                    beaconing, mitre, compliance) -> str:
        """Genera executive summary testuale"""
        lines = []
        
        # Intro
        period_map = {"daily": "giornaliero", "weekly": "settimanale", "monthly": "mensile"}
        lines.append(f"📊 **Report {period_map.get(report_type, report_type)}** generato automaticamente.\n")
        
        # Threat posture
        max_score = anomaly.get('max_score', 0)
        if max_score >= 75:
            threat_level = "🔴 ELEVATA"
        elif max_score >= 50:
            threat_level = "🟠 MODERATA"
        elif max_score >= 25:
            threat_level = "🟡 BASSA"
        else:
            threat_level = "🟢 NOMINALE"
        
        lines.append(f"**Threat Posture:** {threat_level} (max score: {max_score})\n")
        
        # Key metrics
        lines.append("**Metriche Chiave:**")
        lines.append(f"• Anomalie analizzate: {anomaly.get('total_events', 0)}")
        lines.append(f"• Score medio: {anomaly.get('avg_score', 0)}")
        lines.append(f"• Context-Aware reductions: {anomaly.get('context_aware_reductions', 0)} ({anomaly.get('context_effectiveness', 0)}% efficacia)")
        
        if beaconing.get('c2_detected'):
            lines.append(f"• 📡 **C2 Beaconing rilevato**: {beaconing.get('total_detections')} eventi da {beaconing.get('unique_sources')} sorgenti")
        
        if adaptive.get('learning_active'):
            lines.append(f"• 🎓 Adaptive Learning attivo: {adaptive.get('total_feedback')} feedback su {adaptive.get('unique_ips')} IP")
        
        if mitre.get('progression_phase', 0) > 0:
            lines.append(f"• 🔮 Attack chain fase: {mitre.get('phase_info')}")
        
        lines.append(f"\n**Compliance:**")
        lines.append(f"• GDPR: {compliance.get('gdpr_score', 0)}%")
        lines.append(f"• ISO 27001: {compliance.get('iso_27001_score', 0)}%")
        lines.append(f"• Audit events: {compliance.get('audit_events', 0)}")
        
        return "\n".join(lines)
    
    def _generate_recommendations(self, anomaly, adaptive, beaconing, 
                                  mitre, compliance) -> List[str]:
        """Genera raccomandazioni basate sui dati"""
        recommendations = []
        
        # Anomaly-based
        if anomaly.get('max_score', 0) >= 75:
            recommendations.append("⚠️ Investigare picchi di anomalia (score > 75) negli orari critici")
        
        # Beaconing-based
        if beaconing.get('c2_detected'):
            recommendations.append("📡 URGENTE: Analizzare sorgenti beaconing per potenziale C2")
            for tech in beaconing.get('mitre_techniques', [])[:3]:
                recommendations.append(f"   → Verificare tecnica {tech}")
        
        # Adaptive-based
        if not adaptive.get('learning_active') and anomaly.get('total_events', 0) > 100:
            recommendations.append("🎓 Considerare segnalazione FP per pattern ricorrenti")
        
        # MITRE-based
        phase = mitre.get('progression_phase', 0)
        if phase >= 6:
            recommendations.append("🔮 Attack chain in fase avanzata - intensificare monitoraggio")
        
        # Compliance-based
        gdpr = compliance.get('gdpr_score', 0)
        if gdpr < 70 and gdpr > 0:
            recommendations.append(f"📋 GDPR compliance {gdpr}% - rivedere controlli mancanti")
        
        # Context effectiveness
        eff = anomaly.get('context_effectiveness', 0)
        if 0 < eff < 20:
            recommendations.append(f"🕐 Context-Aware efficace solo nel {eff}% dei casi - tuning soglie")
        
        if not recommendations:
            recommendations.append("✅ Sistema operativo in parametri normali - continuare monitoraggio")
        
        return recommendations
    
    # ─────────────────────────────────────────────────────────
    # EXPORT FORMATS
    # ─────────────────────────────────────────────────────────
    
    def to_html(self, report: Dict) -> str:
        """Converti report in HTML stampabile"""
        report_type = report['report_type'].upper()
        period = f"{report['period_start'][:10]} → {report['period_end'][:10]}"
        
        html = f"""<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="UTF-8">
<title>Nanobot SOC - {report_type} Report</title>
<style>
body {{ font-family: 'Segoe UI', Arial, sans-serif; max-width: 1100px; margin: 40px auto; padding: 20px; color: #333; line-height: 1.6; }}
h1 {{ color: #1a73e8; border-bottom: 3px solid #1a73e8; padding-bottom: 10px; }}
h2 {{ color: #1a73e8; margin-top: 30px; border-left: 4px solid #1a73e8; padding-left: 12px; }}
.meta {{ background: #f5f5f5; padding: 15px; border-radius: 8px; margin-bottom: 20px; font-size: 0.9em; color: #666; }}
.section {{ background: white; padding: 20px; margin: 15px 0; border: 1px solid #e0e0e0; border-radius: 8px; }}
.metric {{ display: inline-block; padding: 10px 20px; margin: 5px; background: #f8f9fa; border-radius: 6px; }}
.metric-value {{ font-size: 1.5em; font-weight: bold; color: #1a73e8; }}
.metric-label {{ font-size: 0.85em; color: #666; }}
.summary {{ background: #e8f0fe; padding: 20px; border-left: 4px solid #1a73e8; border-radius: 4px; white-space: pre-line; }}
.recommendation {{ background: #fff3cd; padding: 10px 15px; margin: 8px 0; border-left: 3px solid #ffc107; border-radius: 4px; }}
.critical {{ background: #f8d7da !important; border-left-color: #dc3545 !important; }}
.footer {{ margin-top: 40px; padding-top: 20px; border-top: 1px solid #e0e0e0; color: #999; font-size: 0.85em; text-align: center; }}
@media print {{ body {{ margin: 0; }} }}
</style>
</head>
<body>

<h1>🛡️ Nanobot SOC — {report_type} Report</h1>

<div class="meta">
<strong>Periodo:</strong> {period}<br>
<strong>Generato:</strong> {report['generated_at'][:19]}<br>
<strong>Capability FASE 38:</strong> {', '.join(report['metadata']['fase_38_capabilities'][:3])}...
</div>

<h2>📊 Executive Summary</h2>
<div class="summary">{report['executive_summary']}</div>

<h2>🧠 Anomaly Detection</h2>
<div class="section">
<div class="metric"><div class="metric-value">{report['anomaly']['total_events']}</div><div class="metric-label">Eventi Analizzati</div></div>
<div class="metric"><div class="metric-value">{report['anomaly']['avg_score']}</div><div class="metric-label">Score Medio</div></div>
<div class="metric"><div class="metric-value">{report['anomaly']['max_score']}</div><div class="metric-label">Score Max</div></div>
<div class="metric"><div class="metric-value">{report['anomaly']['context_effectiveness']}%</div><div class="metric-label">Context Efficacia</div></div>
</div>

<h2>🎓 Adaptive Learning</h2>
<div class="section">
<div class="metric"><div class="metric-value">{report['adaptive_learning']['total_feedback']}</div><div class="metric-label">Feedback Totali</div></div>
<div class="metric"><div class="metric-value">{report['adaptive_learning']['unique_ips']}</div><div class="metric-label">IP Unici</div></div>
<div class="metric"><div class="metric-value">{report['adaptive_learning']['avg_reduction']}%</div><div class="metric-label">Riduzione Media</div></div>
</div>

<h2>📡 Beaconing Detection (C2)</h2>
<div class="section">
<div class="metric"><div class="metric-value">{report['beaconing']['total_detections']}</div><div class="metric-label">Detections</div></div>
<div class="metric"><div class="metric-value">{report['beaconing']['unique_sources']}</div><div class="metric-label">Sorgenti Uniche</div></div>
<div class="metric"><div class="metric-value">{report['beaconing']['avg_confidence']}%</div><div class="metric-label">Confidence Media</div></div>
</div>

<h2>🔮 MITRE ATT&CK Predictor</h2>
<div class="section">
<p><strong>Fase attack chain:</strong> {report['mitre']['phase_info']}</p>
<p><strong>Tecniche osservate:</strong> {', '.join(report['mitre']['observed_techniques'][:5]) or 'Nessuna'}</p>
<p><strong>Top predizioni:</strong></p>
<ul>
"""
        
        for pred in report['mitre'].get('predictions', [])[:5]:
            html += f"<li>{pred['name']} ({pred['tactic_id']}) - <strong>{pred['probability']}%</strong></li>\n"
        
        html += """</ul>
</div>

<h2>📋 Compliance</h2>
<div class="section">
<div class="metric"><div class="metric-value">""" + str(report['compliance']['gdpr_score']) + """%</div><div class="metric-label">GDPR</div></div>
<div class="metric"><div class="metric-value">""" + str(report['compliance']['iso_27001_score']) + """%</div><div class="metric-label">ISO 27001</div></div>
<div class="metric"><div class="metric-value">""" + str(report['compliance']['audit_events']) + """</div><div class="metric-label">Audit Events</div></div>
</div>

<h2>💡 Raccomandazioni</h2>
<div class="section">
"""
        
        for rec in report['recommendations']:
            css = 'recommendation critical' if 'URGENTE' in rec else 'recommendation'
            html += f'<div class="{css}">{rec}</div>\n'
        
        html += """</div>

<div class="footer">
Nanobot SOC — FASE 39 Unified Report Generator v1.0<br>
Report generato automaticamente — Confidential
</div>

</body>
</html>"""
        
        return html
    
    def to_markdown(self, report: Dict) -> str:
        """Converti report in Markdown"""
        report_type = report['report_type'].upper()
        period = f"{report['period_start'][:10]} → {report['period_end'][:10]}"
        
        md = f"""# 🛡️ Nanobot SOC — {report_type} Report

**Periodo:** {period}  
**Generato:** {report['generated_at'][:19]}  
**Capability FASE 38:** {', '.join(report['metadata']['fase_38_capabilities'])}

---

## 📊 Executive Summary

{report['executive_summary']}

---

## 🧠 Anomaly Detection

| Metrica | Valore |
|---------|--------|
| Eventi Analizzati | {report['anomaly']['total_events']} |
| Score Medio | {report['anomaly']['avg_score']} |
| Score Max | {report['anomaly']['max_score']} |
| Context Efficacia | {report['anomaly']['context_effectiveness']}% |

## 🎓 Adaptive Learning

| Metrica | Valore |
|---------|--------|
| Feedback Totali | {report['adaptive_learning']['total_feedback']} |
| IP Unici | {report['adaptive_learning']['unique_ips']} |
| Riduzione Media | {report['adaptive_learning']['avg_reduction']}% |

## 📡 Beaconing Detection (C2)

| Metrica | Valore |
|---------|--------|
| Detections | {report['beaconing']['total_detections']} |
| Sorgenti Uniche | {report['beaconing']['unique_sources']} |
| Confidence Media | {report['beaconing']['avg_confidence']}% |
| Tecniche MITRE | {', '.join(report['beaconing']['mitre_techniques']) or 'N/A'} |

## 🔮 MITRE ATT&CK Predictor

**Fase attack chain:** {report['mitre']['phase_info']}  
**Tecniche osservate:** {', '.join(report['mitre']['observed_techniques']) or 'Nessuna'}

**Top Predizioni:**
"""
        
        for i, pred in enumerate(report['mitre'].get('predictions', [])[:5], 1):
            md += f"{i}. **{pred['name']}** ({pred['tactic_id']}) - {pred['probability']}%\n"
        
        md += f"""
## 📋 Compliance

| Framework | Score |
|-----------|-------|
| GDPR | {report['compliance']['gdpr_score']}% |
| ISO 27001 | {report['compliance']['iso_27001_score']}% |
| Audit Events | {report['compliance']['audit_events']} |

## 💡 Raccomandazioni

"""
        
        for rec in report['recommendations']:
            md += f"- {rec}\n"
        
        md += f"""
---

*Generato da Nanobot SOC — FASE 39 Unified Report Generator v1.0*
"""
        
        return md


# ═══════════════════════════════════════════════════════════════
# CLI / MODULE ENTRY POINT
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import sys
    
    gen = UnifiedReportGenerator()
    
    mode = sys.argv[1] if len(sys.argv) > 1 else "daily"
    fmt = sys.argv[2] if len(sys.argv) > 2 else "md"
    
    if mode == "daily":
        report = gen.generate_daily()
    elif mode == "weekly":
        report = gen.generate_weekly()
    elif mode == "monthly":
        report = gen.generate_monthly()
    else:
        print(f"Usage: {sys.argv[0]} [daily|weekly|monthly] [md|html|json]")
        sys.exit(1)
    
    if fmt == "html":
        print(gen.to_html(report))
    elif fmt == "json":
        print(json.dumps(report, indent=2, default=str))
    else:
        print(gen.to_markdown(report))
