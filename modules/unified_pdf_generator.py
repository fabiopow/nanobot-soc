"""
Unified PDF Generator - FASE 39 STEP 6
Genera report PDF professionali multi-pagina per FASE 38 capability.

Features:
- 3 template: Daily / Weekly / Monthly
- Grafici matplotlib embedded (anomaly trend, heatmap)
- Branding Nanobot SOC con header/footer
- Sezioni: Cover, Executive, Metrics, MITRE, Compliance, Recommendations
- Multi-thread safe con cleanup temporanei
"""
import io
import logging
import tempfile
import shutil
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, Optional, List
from collections import Counter

from fpdf import FPDF

logger = logging.getLogger(__name__)

# Matplotlib backend non-interactive per PDF generation
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.dates as mdates

from modules.unified_report_generator import UnifiedReportGenerator


# ═══════════════════════════════════════════════════════════════
# COLOR SCHEME
# ═══════════════════════════════════════════════════════════════

class Colors:
    """Color palette Nanobot SOC"""
    PRIMARY = (26, 115, 232)      # #1a73e8
    SECONDARY = (123, 97, 255)    # #7b61ff
    CYAN = (0, 212, 255)          # #00d4ff
    SUCCESS = (81, 207, 102)      # #51cf66
    WARNING = (245, 158, 11)      # #f59e0b
    DANGER = (255, 107, 107)      # #ff6b6b
    DARK = (13, 17, 23)           # #0d1117
    GRAY = (139, 148, 158)        # #8b949e
    LIGHT_GRAY = (240, 243, 246)  # #f0f3f6


# ═══════════════════════════════════════════════════════════════
# MAIN PDF CLASS
# ═══════════════════════════════════════════════════════════════

class UnifiedReportPDF(FPDF):
    """PDF custom per report unificati FASE 38"""
    
    def __init__(self, report: Dict):
        super().__init__()
        self.report = report
        self.report_type = report.get('report_type', 'daily').upper()
        
        # Configurazione font
        self.set_auto_page_break(auto=True, margin=20)
        
    def header(self):
        """Header con branding Nanobot SOC"""
        # Background band
        self.set_fill_color(*Colors.PRIMARY)
        self.rect(0, 0, self.w, 15, 'F')
        
        # Logo + titolo
        self.set_font('Helvetica', 'B', 11)
        self.set_text_color(255, 255, 255)
        self.set_xy(10, 5)
        self.cell(0, 8, f'NANOBOT SOC - {self.report_type} REPORT', 0, 0, 'L')
        
        # Data report
        self.set_font('Helvetica', '', 8)
        self.set_xy(-40, 5)
        self.cell(30, 8, datetime.now().strftime('%Y-%m-%d'), 0, 1, 'R')
        
        self.ln(10)
        
    def footer(self):
        """Footer con pagina e disclaimer"""
        self.set_y(-15)
        self.set_font('Helvetica', 'I', 7)
        self.set_text_color(*Colors.GRAY)
        self.cell(0, 10, f'Page {self.page_no()}/{{nb}} - Confidential', 0, 0, 'C')
    
    def section_title(self, title: str, color=Colors.PRIMARY):
        """Titolo sezione con bordo colorato"""
        self.set_font('Helvetica', 'B', 13)
        self.set_text_color(*color)
        
        # Bordo sinistro
        self.set_fill_color(*color)
        self.rect(self.l_margin, self.get_y(), 3, 8, 'F')
        
        self.set_x(self.l_margin + 5)
        self.cell(0, 8, title, 0, 1)
        self.ln(3)
    
    def metric_box(self, value: str, label: str, color=Colors.PRIMARY, x: int = None, y: int = None):
        """Box metrica singola"""
        if x is not None:
            self.set_xy(x, y)
        
        box_w = 45
        box_h = 22
        
        # Background
        self.set_fill_color(*Colors.LIGHT_GRAY)
        self.rect(self.get_x(), self.get_y(), box_w, box_h, 'F')
        
        # Value
        self.set_font('Helvetica', 'B', 14)
        self.set_text_color(*color)
        self.set_xy(self.get_x() + 2, self.get_y() + 3)
        self.cell(box_w - 4, 8, str(value), 0, 1, 'C')
        
        # Label
        self.set_font('Helvetica', '', 7)
        self.set_text_color(*Colors.GRAY)
        self.set_xy(self.get_x(), self.get_y())
        self.cell(box_w - 4, 5, label, 0, 0, 'C')
    
    def key_value_row(self, label: str, value: str, label_color=Colors.GRAY):
        """Riga label: value"""
        self.set_font('Helvetica', 'B', 9)
        self.set_text_color(*label_color)
        self.cell(50, 6, f'{label}:', 0, 0)
        
        self.set_font('Helvetica', '', 9)
        self.set_text_color(*Colors.DARK)
        self.multi_cell(0, 6, str(value))
    
    def recommendation_box(self, text: str, critical: bool = False):
        """Box raccomandazione"""
        color = Colors.DANGER if critical else Colors.WARNING
        bg_color = (255, 240, 240) if critical else (255, 248, 230)
        
        self.set_fill_color(*bg_color)
        
        # Calcola altezza
        self.set_font('Helvetica', '', 9)
        lines = self.multi_cell(0, 5, text, dry_run=True, output='LINES')
        box_h = len(lines) * 5 + 6
        
        y_start = self.get_y()
        self.rect(self.l_margin, y_start, 3, box_h, 'F')
        self.set_fill_color(*bg_color)
        self.rect(self.l_margin + 3, y_start, self.w - self.l_margin - self.r_margin - 3, box_h, 'F')
        
        self.set_xy(self.l_margin + 8, y_start + 3)
        self.set_text_color(*Colors.DARK)
        self.multi_cell(self.w - self.l_margin - self.r_margin - 15, 5, text)
        self.ln(4)


# ═══════════════════════════════════════════════════════════════
# CHART GENERATOR
# ═══════════════════════════════════════════════════════════════

class ChartGenerator:
    """Genera grafici matplotlib come immagini temporanee"""
    
    def __init__(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix='nanobot_charts_'))
        self.charts_created = []
    
    def __del__(self):
        """Cleanup directory temporanea"""
        try:
            if hasattr(self, 'temp_dir') and self.temp_dir.exists():
                shutil.rmtree(self.temp_dir, ignore_errors=True)
        except:
            pass
    
    def generate_anomaly_trend(self, history_data: List[Dict], title: str = "Anomaly Score Trend") -> Optional[str]:
        """Grafico line trend anomaly score"""
        try:
            if not history_data or len(history_data) < 2:
                return None
            
            # Estrai dati
            timestamps = []
            scores = []
            for rec in history_data[-96:]:  # Max 96 punti (24h x 4/hour)
                try:
                    ts = datetime.fromisoformat(rec['timestamp'])
                    timestamps.append(ts)
                    scores.append(rec.get('score', 0))
                except:
                    continue
            
            if len(timestamps) < 2:
                return None
            
            # Crea grafico
            fig, ax = plt.subplots(figsize=(10, 4), dpi=100)
            ax.plot(timestamps, scores, color='#00d4ff', linewidth=2, label='Score')
            
            # Threshold lines
            ax.axhline(y=75, color='#ff6b6b', linestyle='--', alpha=0.7, label='Critical (75)')
            ax.axhline(y=50, color='#f59e0b', linestyle='--', alpha=0.7, label='High (50)')
            
            ax.set_title(title, fontsize=12, fontweight='bold', color='#1a73e8')
            ax.set_xlabel('Time')
            ax.set_ylabel('Anomaly Score')
            ax.set_ylim(0, 100)
            ax.grid(True, alpha=0.3)
            ax.legend(loc='upper right')
            ax.xaxis.set_major_formatter(mdates.DateFormatter('%H:%M'))
            
            # Salva
            chart_path = self.temp_dir / f'anomaly_trend_{datetime.now().strftime("%H%M%S")}.png'
            plt.savefig(chart_path, bbox_inches='tight', facecolor='white')
            plt.close()
            
            self.charts_created.append(str(chart_path))
            return str(chart_path)
            
        except Exception as e:
            logger.error(f"Errore generate_anomaly_trend: {e}")
            return None
    
    def generate_component_bar(self, components: Dict, title: str = "ML Components") -> Optional[str]:
        """Grafico barre componenti ML"""
        try:
            if not components:
                return None
            
            labels = list(components.keys())
            values = list(components.values())
            
            colors = ['#00d4ff', '#7b61ff', '#f59e0b', '#51cf66'][:len(labels)]
            
            fig, ax = plt.subplots(figsize=(8, 3), dpi=100)
            bars = ax.barh(labels, values, color=colors, alpha=0.8)
            
            # Valori sulle barre
            for bar, value in zip(bars, values):
                ax.text(bar.get_width() + 1, bar.get_y() + bar.get_height()/2, 
                       f'{value:.1f}', va='center', fontsize=9)
            
            ax.set_title(title, fontsize=12, fontweight='bold', color='#1a73e8')
            ax.set_xlabel('Score')
            ax.set_xlim(0, max(values) * 1.2 if values else 100)
            ax.grid(True, axis='x', alpha=0.3)
            
            chart_path = self.temp_dir / f'component_bar_{datetime.now().strftime("%H%M%S")}.png'
            plt.savefig(chart_path, bbox_inches='tight', facecolor='white')
            plt.close()
            
            self.charts_created.append(str(chart_path))
            return str(chart_path)
            
        except Exception as e:
            logger.error(f"Errore generate_component_bar: {e}")
            return None
    
    def generate_compliance_gauge(self, gdpr: float, iso: float) -> Optional[str]:
        """Grafico gauge compliance"""
        try:
            fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8, 4), dpi=100)
            
            # GDPR gauge
            ax1.pie([gdpr, 100-gdpr], colors=['#51cf66', '#e0e0e0'], 
                   startangle=90, counterclock=False,
                   wedgeprops=dict(width=0.4, edgecolor='white'))
            ax1.text(0, 0, f'{gdpr:.0f}%', ha='center', va='center', 
                    fontsize=16, fontweight='bold', color='#51cf66')
            ax1.set_title('GDPR', fontsize=11, fontweight='bold')
            
            # ISO gauge
            ax2.pie([iso, 100-iso], colors=['#00d4ff', '#e0e0e0'], 
                   startangle=90, counterclock=False,
                   wedgeprops=dict(width=0.4, edgecolor='white'))
            ax2.text(0, 0, f'{iso:.0f}%', ha='center', va='center', 
                    fontsize=16, fontweight='bold', color='#00d4ff')
            ax2.set_title('ISO 27001', fontsize=11, fontweight='bold')
            
            plt.tight_layout()
            
            chart_path = self.temp_dir / f'compliance_{datetime.now().strftime("%H%M%S")}.png'
            plt.savefig(chart_path, bbox_inches='tight', facecolor='white')
            plt.close()
            
            self.charts_created.append(str(chart_path))
            return str(chart_path)
            
        except Exception as e:
            logger.error(f"Errore generate_compliance_gauge: {e}")
            return None


# ═══════════════════════════════════════════════════════════════
# MAIN GENERATOR
# ═══════════════════════════════════════════════════════════════

class UnifiedPDFGenerator:
    """Generatore PDF unificati FASE 38"""
    
    def __init__(self):
        self.report_gen = UnifiedReportGenerator()
        self.chart_gen = ChartGenerator()
    
    def generate(self, period: str = 'daily') -> Optional[bytes]:
        """
        Genera PDF per periodo specificato
        Returns: bytes PDF o None se errore
        """
        try:
            # Genera report
            if period == 'daily':
                report = self.report_gen.generate_daily()
            elif period == 'weekly':
                report = self.report_gen.generate_weekly()
            elif period == 'monthly':
                report = self.report_gen.generate_monthly()
            else:
                logger.error(f"Periodo non valido: {period}")
                return None
            
            # Crea PDF
            pdf = UnifiedReportPDF(report)
            pdf.alias_nb_pages()
            
            # ─── PAGE 1: COVER + EXECUTIVE ───
            pdf.add_page()
            self._render_cover(pdf, report)
            self._render_executive(pdf, report)
            
            # ─── PAGE 2: METRICS + CHARTS ───
            pdf.add_page()
            self._render_metrics(pdf, report)
            
            # ─── PAGE 3: MITRE + COMPLIANCE ───
            pdf.add_page()
            self._render_mitre(pdf, report)
            self._render_compliance(pdf, report)
            
            # ─── PAGE 4: RECOMMENDATIONS ───
            pdf.add_page()
            self._render_recommendations(pdf, report)
            
            # Genera bytes PDF
            return pdf.output()
            
        except Exception as e:
            logger.error(f"Errore generazione PDF: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def _render_cover(self, pdf: UnifiedReportPDF, report: Dict):
        """Pagina cover con titolo"""
        pdf.ln(30)
        
        # Titolo principale
        pdf.set_font('Helvetica', 'B', 32)
        pdf.set_text_color(*Colors.PRIMARY)
        pdf.cell(0, 15, 'NANOBOT SOC', 0, 1, 'C')
        
        pdf.set_font('Helvetica', '', 16)
        pdf.set_text_color(*Colors.SECONDARY)
        pdf.cell(0, 10, f'{report["report_type"].upper()} REPORT', 0, 1, 'C')
        
        pdf.ln(10)
        
        # Periodo
        pdf.set_font('Helvetica', '', 11)
        pdf.set_text_color(*Colors.GRAY)
        period_start = report['period_start'][:10]
        period_end = report['period_end'][:10]
        pdf.cell(0, 8, f'Period: {period_start} → {period_end}', 0, 1, 'C')
        pdf.cell(0, 8, f'Generated: {report["generated_at"][:19]}', 0, 1, 'C')
        
        pdf.ln(15)
        
        # Capability FASE 38
        pdf.set_font('Helvetica', 'B', 10)
        pdf.set_text_color(*Colors.DARK)
        pdf.cell(0, 8, 'FASE 38 Capabilities Covered:', 0, 1, 'C')
        
        pdf.set_font('Helvetica', '', 9)
        pdf.set_text_color(*Colors.GRAY)
        capabilities = report['metadata']['fase_38_capabilities']
        for i, cap in enumerate(capabilities):
            pdf.cell(0, 6, f'• {cap}', 0, 1, 'C')
    
    def _render_executive(self, pdf: UnifiedReportPDF, report: Dict):
        """Executive summary"""
        pdf.section_title('Executive Summary', Colors.PRIMARY)
        
        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(*Colors.DARK)
        
        # Rimuovi markdown per PDF
        summary = report['executive_summary']
        summary = summary.replace('**', '').replace('*', '')
        
        pdf.multi_cell(0, 6, summary)
        pdf.ln(10)
    
    def _render_metrics(self, pdf: UnifiedReportPDF, report: Dict):
        """Metriche chiave con grafici"""
        pdf.section_title('Key Metrics', Colors.CYAN)
        
        anomaly = report['anomaly']
        adaptive = report['adaptive_learning']
        beaconing = report['beaconing']
        
        # Metrics boxes
        x_start = pdf.l_margin
        y_start = pdf.get_y()
        
        pdf.metric_box(str(anomaly['total_events']), 'Anomalies Analyzed', Colors.PRIMARY, x_start, y_start)
        pdf.metric_box(str(anomaly['avg_score']), 'Avg Score', Colors.CYAN, x_start + 50, y_start)
        pdf.metric_box(str(anomaly['max_score']), 'Max Score', Colors.DANGER, x_start + 100, y_start)
        pdf.metric_box(f"{anomaly['context_effectiveness']}%", 'Context Effectiveness', Colors.SECONDARY, x_start + 150, y_start)
        
        pdf.set_xy(pdf.l_margin, y_start + 28)
        
        pdf.metric_box(str(adaptive['total_feedback']), 'FP Feedback', Colors.SUCCESS, x_start, pdf.get_y())
        pdf.metric_box(str(adaptive['unique_ips']), 'IPs Learned', Colors.CYAN, x_start + 50, pdf.get_y())
        pdf.metric_box(f"{adaptive['avg_reduction']}%", 'Avg Reduction', Colors.SECONDARY, x_start + 100, pdf.get_y())
        pdf.metric_box(str(beaconing['total_detections']), 'C2 Detections', Colors.DANGER, x_start + 150, pdf.get_y())
        
        pdf.ln(35)
        
        # Grafico anomaly trend (da history)
        try:
            # Carica history per grafico
            import json
            history_file = Path('/opt/nanobot/data/ai_anomaly_history.json')
            if history_file.exists():
                with open(history_file) as f:
                    history = json.load(f)
                
                # Filtra per periodo
                from datetime import datetime
                period_start = datetime.fromisoformat(report['period_start'])
                filtered = [h for h in history 
                           if datetime.fromisoformat(h['timestamp']) >= period_start]
                
                chart_path = self.chart_gen.generate_anomaly_trend(
                    filtered, 
                    f"Anomaly Score Trend ({report['report_type'].title()})"
                )
                
                if chart_path:
                    pdf.section_title('Anomaly Trend', Colors.PRIMARY)
                    pdf.image(chart_path, x=pdf.l_margin, w=190)
                    pdf.ln(10)
        except Exception as e:
            logger.error(f"Errore grafico trend: {e}")
        
        # Grafico componenti ML
        components = anomaly.get('level_distribution', {})
        if components:
            chart_path = self.chart_gen.generate_component_bar(
                {k: v for k, v in components.items()},
                'Alert Level Distribution'
            )
            if chart_path:
                pdf.image(chart_path, x=pdf.l_margin, w=150)
    
    def _render_mitre(self, pdf: UnifiedReportPDF, report: Dict):
        """Sezione MITRE Predictor"""
        pdf.section_title('MITRE ATT&CK Predictor', Colors.SECONDARY)
        
        mitre = report['mitre']
        
        pdf.key_value_row('Attack Chain Phase', mitre.get('phase_info', 'N/A'), Colors.DARK)
        pdf.key_value_row('Attack Maturity', mitre.get('attack_maturity', 'unknown').upper(), Colors.DANGER if mitre.get('attack_maturity') == 'late' else Colors.WARNING)
        
        techniques = mitre.get('observed_techniques', [])
        if techniques:
            pdf.key_value_row('Observed Techniques', ', '.join(techniques[:5]), Colors.GRAY)
        
        pdf.ln(5)
        
        # Top predictions
        predictions = mitre.get('predictions', [])
        if predictions:
            pdf.set_font('Helvetica', 'B', 10)
            pdf.set_text_color(*Colors.PRIMARY)
            pdf.cell(0, 6, 'Top Predictions:', 0, 1)
            
            for i, pred in enumerate(predictions[:5], 1):
                pdf.set_font('Helvetica', '', 9)
                pdf.set_text_color(*Colors.DARK)
                pdf.cell(8, 6, f'{i}.', 0, 0)
                pdf.cell(80, 6, pred['name'], 0, 0)
                pdf.set_font('Helvetica', 'B', 9)
                pdf.set_text_color(*Colors.SECONDARY)
                pdf.cell(0, 6, f"{pred['probability']}%", 0, 1)
    
    def _render_compliance(self, pdf: UnifiedReportPDF, report: Dict):
        """Sezione compliance"""
        pdf.ln(10)
        pdf.section_title('Compliance Status', Colors.SUCCESS)
        
        compliance = report['compliance']
        
        # Grafico gauge
        chart_path = self.chart_gen.generate_compliance_gauge(
            compliance['gdpr_score'],
            compliance['iso_27001_score']
        )
        
        if chart_path:
            pdf.image(chart_path, x=pdf.l_margin + 20, w=150)
            pdf.ln(10)
        
        pdf.key_value_row('GDPR Score', f"{compliance['gdpr_score']}%", Colors.SUCCESS)
        pdf.key_value_row('ISO 27001 Score', f"{compliance['iso_27001_score']}%", Colors.CYAN)
        pdf.key_value_row('Audit Events', str(compliance['audit_events']), Colors.GRAY)
        pdf.key_value_row('Controls Assessed', str(compliance['controls_assessed']), Colors.GRAY)
    
    def _render_recommendations(self, pdf: UnifiedReportPDF, report: Dict):
        """Sezione raccomandazioni"""
        pdf.section_title('Recommendations', Colors.WARNING)
        
        recommendations = report.get('recommendations', [])
        
        if not recommendations:
            pdf.set_font('Helvetica', 'I', 10)
            pdf.set_text_color(*Colors.GRAY)
            pdf.cell(0, 8, 'System operating within normal parameters.', 0, 1)
            return
        
        for rec in recommendations:
            is_critical = 'URGENTE' in rec or 'URGENT' in rec
            pdf.recommendation_box(rec, critical=is_critical)


# ═══════════════════════════════════════════════════════════════
# CLI ENTRY POINT
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import sys
    
    gen = UnifiedPDFGenerator()
    period = sys.argv[1] if len(sys.argv) > 1 else 'daily'
    output_file = sys.argv[2] if len(sys.argv) > 2 else None
    
    print(f"Generating {period} PDF...")
    pdf_bytes = gen.generate(period)
    
    if pdf_bytes:
        if output_file:
            Path(output_file).write_bytes(pdf_bytes)
            print(f"✅ Saved to {output_file} ({len(pdf_bytes)} bytes)")
        else:
            # Salva in data/reports/
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            output_path = Path(f'/opt/nanobot/data/reports/unified_{period}_{timestamp}.pdf')
            output_path.write_bytes(pdf_bytes)
            print(f"✅ Saved to {output_path} ({len(pdf_bytes)} bytes)")
    else:
        print("❌ PDF generation failed")
