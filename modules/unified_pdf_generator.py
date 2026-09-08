"""
Unified PDF Generator - FASE 39 STEP 6
Con sanitizzazione Unicode per compatibilita fpdf2 Latin-1.
"""
import io
import logging
import tempfile
import shutil
import re
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, Optional, List
from collections import Counter

from fpdf import FPDF, XPos, YPos

logger = logging.getLogger(__name__)

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.dates as mdates

from modules.unified_report_generator import UnifiedReportGenerator


# Unicode sanitizer
def _clean(text: str) -> str:
    """Sanitizza testo per fpdf2 Latin-1."""
    if not isinstance(text, str):
        text = str(text)
    
    replacements = {
        chr(0x2192): "->",
        chr(0x2190): "<-",
        chr(0x2191): "^",
        chr(0x2193): "v",
        chr(0x2022): "-",
        chr(0x00B7): "-",
        chr(0x25AA): "-",
        chr(0x25B8): ">",
        chr(0x25BA): ">",
        chr(0x2713): "[OK]",
        chr(0x2717): "[X]",
        chr(0x2014): "-",
        chr(0x2013): "-",
        chr(0x2018): chr(0x27),
        chr(0x2019): chr(0x27),
        chr(0x201C): chr(0x22),
        chr(0x201D): chr(0x22),
        chr(0x2026): "...",
        chr(0x00D7): "x",
        chr(0x00F7): "/",
    }
    for old, new in replacements.items():
        text = text.replace(old, new)
    
    emoji_pattern = re.compile(
        "[" +
        "\U0001F300-\U0001FAFF" +
        "\U00002702-\U000027B0" +
        "\U0000FE00-\U0000FE0F" +
        "\U0001F900-\U0001F9FF" +
        "\U0001FA00-\U0001FA6F" +
        "\U0001FA70-\U0001FAFF" +
        "]+", flags=re.UNICODE
    )
    text = emoji_pattern.sub("", text)
    text = text.replace("**", "").replace("*", "").replace("`", "")
    cleaned = []
    for char in text:
        try:
            char.encode("latin-1")
            cleaned.append(char)
        except UnicodeEncodeError:
            cleaned.append("?")
    return "".join(cleaned).strip()


class Colors:
    PRIMARY = (26, 115, 232)
    SECONDARY = (123, 97, 255)
    CYAN = (0, 212, 255)
    SUCCESS = (81, 207, 102)
    WARNING = (245, 158, 11)
    DANGER = (255, 107, 107)
    DARK = (13, 17, 23)
    GRAY = (139, 148, 158)
    LIGHT_GRAY = (240, 243, 246)


class UnifiedReportPDF(FPDF):
    """PDF custom per report unificati FASE 38"""
    def __init__(self, report: Dict):
        super().__init__()
        self.report = report
        self.report_type = report.get("report_type", "daily").upper()
        self.set_auto_page_break(auto=True, margin=20)
    
    def header(self):
        self.set_fill_color(*Colors.PRIMARY)
        self.rect(0, 0, self.w, 15, "F")
        self.set_font("Helvetica", "B", 11)
        self.set_text_color(255, 255, 255)
        self.set_xy(10, 5)
        self.cell(0, 8, f"NANOBOT SOC - {self.report_type} REPORT",
                  new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_font("Helvetica", "", 8)
        self.set_xy(-40, 5)
        self.cell(30, 8, datetime.now().strftime("%Y-%m-%d"),
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(10)
    
    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 7)
        self.set_text_color(*Colors.GRAY)
        footer_text = f"Page {self.page_no()}/{{nb}} - Confidential"
        self.set_x(self.l_margin)
        self.cell(self.w - self.l_margin - self.r_margin, 10, footer_text,
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    
    def section_title(self, title: str, color=Colors.PRIMARY):
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(*color)
        self.set_fill_color(*color)
        self.rect(self.l_margin, self.get_y(), 3, 8, "F")
        self.set_x(self.l_margin + 5)
        self.cell(self.w - self.l_margin - self.r_margin - 5, 8, _clean(title),
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(3)
    
    def metric_box(self, value: str, label: str, color=Colors.PRIMARY, x=None, y=None):
        if x is not None: self.set_xy(x, y)
        box_w, box_h = 45, 22
        self.set_fill_color(*Colors.LIGHT_GRAY)
        self.rect(self.get_x(), self.get_y(), box_w, box_h, "F")
        self.set_font("Helvetica", "B", 14)
        self.set_text_color(*color)
        self.set_xy(self.get_x() + 2, self.get_y() + 3)
        self.cell(box_w - 4, 8, _clean(str(value)),
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
        self.set_font("Helvetica", "", 7)
        self.set_text_color(*Colors.GRAY)
        # Torna alla posizione originale della box per il label
        self.set_xy(x + 2, y + 13)
        self.cell(box_w - 4, 5, _clean(label),
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    
    def key_value_row(self, label: str, value: str, label_color=Colors.GRAY):
        # Salva Y corrente
        y_start = self.get_y()
        # Label
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(*label_color)
        self.set_xy(self.l_margin, y_start)
        self.cell(50, 6, _clean(f"{label}:"),
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        # Value - con larghezza esplicita
        self.set_font("Helvetica", "", 9)
        self.set_text_color(*Colors.DARK)
        self.set_xy(self.l_margin + 50, y_start)
        available_w = self.w - self.l_margin - self.r_margin - 50
        if available_w < 20: available_w = 100
        self.multi_cell(available_w, 6, _clean(str(value)))
    
    def recommendation_box(self, text: str, critical: bool = False):
        color = Colors.DANGER if critical else Colors.WARNING
        bg_color = (255, 240, 240) if critical else (255, 248, 230)
        self.set_fill_color(*bg_color)
        self.set_font("Helvetica", "", 9)
        text_w = self.w - self.l_margin - self.r_margin - 15
        lines_count = self.multi_cell(text_w, 5, _clean(text), dry_run=True, output="LINES")
        box_h = len(lines_count) * 5 + 6
        y_start = self.get_y()
        self.set_fill_color(*color)
        self.rect(self.l_margin, y_start, 3, box_h, "F")
        self.set_fill_color(*bg_color)
        self.rect(self.l_margin + 3, y_start, self.w - self.l_margin - self.r_margin - 3, box_h, "F")
        self.set_xy(self.l_margin + 8, y_start + 3)
        self.set_text_color(*Colors.DARK)
        self.multi_cell(text_w, 5, _clean(text))
        self.ln(4)


class ChartGenerator:
    def __init__(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="nanobot_charts_"))
    
    def __del__(self):
        try:
            if hasattr(self, "temp_dir") and self.temp_dir.exists():
                shutil.rmtree(self.temp_dir, ignore_errors=True)
        except Exception: pass
    
    def generate_anomaly_trend(self, history_data, title="Anomaly Score Trend"):
        try:
            if not history_data or len(history_data) < 2: return None
            timestamps, scores = [], []
            for rec in history_data[-96:]:
                try:
                    ts = datetime.fromisoformat(rec["timestamp"])
                    timestamps.append(ts)
                    scores.append(rec.get("score", 0))
                except: continue
            if len(timestamps) < 2: return None
            fig, ax = plt.subplots(figsize=(10, 4), dpi=100)
            ax.plot(timestamps, scores, color="#00d4ff", linewidth=2, label="Score")
            ax.axhline(y=75, color="#ff6b6b", linestyle="--", alpha=0.7, label="Critical")
            ax.axhline(y=50, color="#f59e0b", linestyle="--", alpha=0.7, label="High")
            ax.set_title(title, fontsize=12, fontweight="bold", color="#1a73e8")
            ax.set_xlabel("Time")
            ax.set_ylabel("Anomaly Score")
            ax.set_ylim(0, 100)
            ax.grid(True, alpha=0.3)
            ax.legend(loc="upper right")
            ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
            chart_path = self.temp_dir / f"trend_{datetime.now().strftime('%H%M%S')}.png"
            plt.savefig(chart_path, bbox_inches="tight", facecolor="white")
            plt.close()
            return str(chart_path)
        except Exception as e:
            logger.error(f"Errore trend: {e}")
            return None
    
    def generate_component_bar(self, components, title="ML Components"):
        try:
            if not components: return None
            labels = list(components.keys())
            values = list(components.values())
            colors = ["#00d4ff", "#7b61ff", "#f59e0b", "#51cf66"][:len(labels)]
            fig, ax = plt.subplots(figsize=(8, 3), dpi=100)
            bars = ax.barh(labels, values, color=colors, alpha=0.8)
            for bar, value in zip(bars, values):
                ax.text(bar.get_width() + 1, bar.get_y() + bar.get_height()/2,
                       f"{value:.1f}", va="center", fontsize=9)
            ax.set_title(title, fontsize=12, fontweight="bold", color="#1a73e8")
            ax.set_xlabel("Score")
            ax.set_xlim(0, max(values) * 1.2 if values else 100)
            ax.grid(True, axis="x", alpha=0.3)
            chart_path = self.temp_dir / f"bar_{datetime.now().strftime('%H%M%S')}.png"
            plt.savefig(chart_path, bbox_inches="tight", facecolor="white")
            plt.close()
            return str(chart_path)
        except Exception as e:
            logger.error(f"Errore bar: {e}")
            return None
    
    def generate_compliance_gauge(self, gdpr, iso):
        try:
            fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8, 4), dpi=100)
            ax1.pie([gdpr, 100-gdpr], colors=["#51cf66", "#e0e0e0"],
                   startangle=90, counterclock=False,
                   wedgeprops=dict(width=0.4, edgecolor="white"))
            ax1.text(0, 0, f"{gdpr:.0f}%", ha="center", va="center",
                    fontsize=16, fontweight="bold", color="#51cf66")
            ax1.set_title("GDPR", fontsize=11, fontweight="bold")
            ax2.pie([iso, 100-iso], colors=["#00d4ff", "#e0e0e0"],
                   startangle=90, counterclock=False,
                   wedgeprops=dict(width=0.4, edgecolor="white"))
            ax2.text(0, 0, f"{iso:.0f}%", ha="center", va="center",
                    fontsize=16, fontweight="bold", color="#00d4ff")
            ax2.set_title("ISO 27001", fontsize=11, fontweight="bold")
            plt.tight_layout()
            chart_path = self.temp_dir / f"gauge_{datetime.now().strftime('%H%M%S')}.png"
            plt.savefig(chart_path, bbox_inches="tight", facecolor="white")
            plt.close()
            return str(chart_path)
        except Exception as e:
            logger.error(f"Errore gauge: {e}")
            return None


class UnifiedPDFGenerator:
    def __init__(self):
        self.report_gen = UnifiedReportGenerator()
        self.chart_gen = ChartGenerator()
    
    def generate(self, period="daily"):
        try:
            if period == "daily": report = self.report_gen.generate_daily()
            elif period == "weekly": report = self.report_gen.generate_weekly()
            elif period == "monthly": report = self.report_gen.generate_monthly()
            else: return None
            pdf = UnifiedReportPDF(report)
            pdf.alias_nb_pages()
            pdf.add_page()
            self._render_cover(pdf, report)
            self._render_executive(pdf, report)
            pdf.add_page()
            self._render_metrics(pdf, report)
            pdf.add_page()
            self._render_mitre(pdf, report)
            self._render_compliance(pdf, report)
            pdf.add_page()
            self._render_recommendations(pdf, report)
            # Converti in bytes esplicito (pdf.output() può tornare bytearray)
            output = pdf.output()
            return bytes(output) if isinstance(output, bytearray) else output
        except Exception as e:
            logger.error(f"Errore generazione PDF: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def _render_cover(self, pdf, report):
        pdf.ln(30)
        pdf.set_font("Helvetica", "B", 32)
        pdf.set_text_color(*Colors.PRIMARY)
        pdf.cell(0, 15, "NANOBOT SOC",
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
        pdf.set_font("Helvetica", "", 16)
        pdf.set_text_color(*Colors.SECONDARY)
        pdf.cell(0, 10, f"{report['report_type'].upper()} REPORT",
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
        pdf.ln(10)
        pdf.set_font("Helvetica", "", 11)
        pdf.set_text_color(*Colors.GRAY)
        ps = report["period_start"][:10]
        pe = report["period_end"][:10]
        pdf.cell(0, 8, f"Period: {ps} -> {pe}",
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
        pdf.cell(0, 8, f"Generated: {report['generated_at'][:19]}",
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
        pdf.ln(15)
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(*Colors.DARK)
        pdf.cell(0, 8, "FASE 38 Capabilities Covered:",
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(*Colors.GRAY)
        for cap in report["metadata"]["fase_38_capabilities"]:
            pdf.cell(0, 6, f"- {_clean(cap)}",
                     new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    
    def _render_executive(self, pdf, report):
        pdf.section_title("Executive Summary", Colors.PRIMARY)
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(*Colors.DARK)
        w = pdf.w - pdf.l_margin - pdf.r_margin
        pdf.multi_cell(w, 6, _clean(report["executive_summary"]))
        pdf.ln(10)
    
    def _render_metrics(self, pdf, report):
        pdf.section_title("Key Metrics", Colors.CYAN)
        a = report["anomaly"]
        ad = report["adaptive_learning"]
        b = report["beaconing"]
        x = pdf.l_margin
        y = pdf.get_y()
        pdf.metric_box(str(a["total_events"]), "Anomalies", Colors.PRIMARY, x, y)
        pdf.metric_box(str(a["avg_score"]), "Avg Score", Colors.CYAN, x + 50, y)
        pdf.metric_box(str(a["max_score"]), "Max Score", Colors.DANGER, x + 100, y)
        pdf.metric_box(f"{a['context_effectiveness']}%", "Context", Colors.SECONDARY, x + 150, y)
        pdf.set_xy(pdf.l_margin, y + 28)
        y2 = pdf.get_y()
        pdf.metric_box(str(ad["total_feedback"]), "FP Feedback", Colors.SUCCESS, x, y2)
        pdf.metric_box(str(ad["unique_ips"]), "IPs Learned", Colors.CYAN, x + 50, y2)
        pdf.metric_box(f"{ad['avg_reduction']}%", "Avg Reduction", Colors.SECONDARY, x + 100, y2)
        pdf.metric_box(str(b["total_detections"]), "C2 Detect", Colors.DANGER, x + 150, y2)
        pdf.ln(35)
        try:
            import json
            hf = Path("/opt/nanobot/data/ai_anomaly_history.json")
            if hf.exists():
                with open(hf) as f: history = json.load(f)
                ps = datetime.fromisoformat(report["period_start"])
                filtered = [h for h in history if datetime.fromisoformat(h["timestamp"]) >= ps]
                cp = self.chart_gen.generate_anomaly_trend(filtered, f"Anomaly Trend ({report['report_type'].title()})")
                if cp:
                    pdf.section_title("Anomaly Trend", Colors.PRIMARY)
                    pdf.image(cp, x=pdf.l_margin, w=190)
                    pdf.ln(10)
        except Exception as e: logger.error(f"Chart error: {e}")
        comp = a.get("level_distribution", {})
        if comp:
            cp = self.chart_gen.generate_component_bar(comp, "Alert Level Distribution")
            if cp: pdf.image(cp, x=pdf.l_margin, w=150)
    
    def _render_mitre(self, pdf, report):
        pdf.section_title("MITRE ATT&CK Predictor", Colors.SECONDARY)
        m = report["mitre"]
        pdf.key_value_row("Attack Chain Phase", m.get("phase_info", "N/A"), Colors.DARK)
        mat = m.get("attack_maturity", "unknown")
        c = Colors.DANGER if mat == "late" else Colors.WARNING
        pdf.key_value_row("Attack Maturity", str(mat).upper(), c)
        techs = m.get("observed_techniques", [])
        if techs: pdf.key_value_row("Observed Techniques", ", ".join(techs[:5]), Colors.GRAY)
        pdf.ln(5)
        preds = m.get("predictions", [])
        if preds:
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(*Colors.PRIMARY)
            pdf.cell(0, 6, "Top Predictions:",
                     new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            for i, p in enumerate(preds[:5], 1):
                pdf.set_font("Helvetica", "", 9)
                pdf.set_text_color(*Colors.DARK)
                pdf.cell(8, 6, f"{i}.", new_x=XPos.RIGHT, new_y=YPos.TOP)
                pdf.cell(80, 6, _clean(p["name"]), new_x=XPos.RIGHT, new_y=YPos.TOP)
                pdf.set_font("Helvetica", "B", 9)
                pdf.set_text_color(*Colors.SECONDARY)
                pdf.cell(0, 6, f"{p['probability']}%",
                         new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    
    def _render_compliance(self, pdf, report):
        pdf.ln(10)
        pdf.section_title("Compliance Status", Colors.SUCCESS)
        c = report["compliance"]
        cp = self.chart_gen.generate_compliance_gauge(c["gdpr_score"], c["iso_27001_score"])
        if cp:
            pdf.image(cp, x=pdf.l_margin + 20, w=150)
            pdf.ln(10)
        pdf.key_value_row("GDPR Score", f"{c['gdpr_score']}%", Colors.SUCCESS)
        pdf.key_value_row("ISO 27001 Score", f"{c['iso_27001_score']}%", Colors.CYAN)
        pdf.key_value_row("Audit Events", str(c["audit_events"]), Colors.GRAY)
        pdf.key_value_row("Controls Assessed", str(c["controls_assessed"]), Colors.GRAY)
    
    def _render_recommendations(self, pdf, report):
        pdf.section_title("Recommendations", Colors.WARNING)
        recs = report.get("recommendations", [])
        if not recs:
            pdf.set_font("Helvetica", "I", 10)
            pdf.set_text_color(*Colors.GRAY)
            pdf.cell(0, 8, "System operating within normal parameters.",
                     new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            return
        for rec in recs:
            critical = "URGENTE" in rec or "URGENT" in rec
            pdf.recommendation_box(rec, critical=critical)


if __name__ == "__main__":
    import sys
    gen = UnifiedPDFGenerator()
    period = sys.argv[1] if len(sys.argv) > 1 else "daily"
    out = sys.argv[2] if len(sys.argv) > 2 else None
    print(f"Generating {period} PDF...")
    pdf_bytes = gen.generate(period)
    if pdf_bytes:
        if out:
            Path(out).write_bytes(pdf_bytes)
            print(f"OK: {out} ({len(pdf_bytes)} bytes)")
        else:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            out_path = Path(f"/opt/nanobot/data/reports/unified_{period}_{ts}.pdf")
            out_path.write_bytes(pdf_bytes)
            print(f"OK: {out_path} ({len(pdf_bytes)} bytes)")
    else:
        print("FAILED")