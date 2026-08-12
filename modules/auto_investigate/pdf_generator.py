"""
PDF Generator: genera report professionali in formato PDF
Usa fpdf2 per generazione PDF affidabile
"""
import logging
from datetime import datetime
from fpdf import FPDF

logger = logging.getLogger(__name__)


class IncidentPDF(FPDF):
    """PDF personalizzato per incident report"""
    
    def header(self):
        self.set_font('Arial', 'B', 16)
        self.set_text_color(0, 102, 204)
        self.cell(0, 10, 'INCIDENT REPORT', 0, 1, 'C')
        self.ln(5)
    
    def footer(self):
        self.set_y(-15)
        self.set_font('Arial', 'I', 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f'Nanobot SOC - Pagina {self.page_no()}', 0, 0, 'C')
    
    def section_title(self, title):
        self.set_font('Arial', 'B', 12)
        self.set_text_color(0, 102, 204)
        self.cell(0, 10, title, 0, 1)
        self.ln(2)
    
    def field_row(self, label, value):
        self.set_font('Arial', 'B', 10)
        self.set_text_color(85, 85, 85)
        self.cell(40, 6, label + ':', 0, 0)
        self.set_font('Arial', '', 10)
        self.set_text_color(0, 0, 0)
        self.multi_cell(0, 6, str(value))
        self.ln(2)
    
    def paragraph(self, text):
        self.set_font('Arial', '', 10)
        self.set_text_color(0, 0, 0)
        self.multi_cell(0, 6, str(text))
        self.ln(3)


def generate_pdf_report(incident: dict) -> bytes:
    """
    Genera report PDF per un incidente usando fpdf2.
    """
    logger.info(f"[PDF Generator] Generazione PDF per incidente: {incident.get('id', 'unknown')}")
    
    try:
        pdf = IncidentPDF()
        pdf.add_page()
        
        # Data generazione
        pdf.set_font('Arial', '', 9)
        pdf.set_text_color(100, 100, 100)
        pdf.cell(0, 5, f"Generato il: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1)
        pdf.ln(8)
        
        # Informazioni Generali
        pdf.section_title('Informazioni Generali')
        pdf.field_row('ID', incident.get('id', 'N/A'))
        pdf.field_row('Severity', incident.get('severity', 'N/A'))
        pdf.field_row('Stato', incident.get('status', 'N/A'))
        pdf.field_row('Creato', incident.get('created_at', 'N/A'))
        pdf.ln(5)
        
        # Descrizione
        pdf.section_title('Descrizione')
        pdf.paragraph(incident.get('description', 'Nessuna descrizione disponibile'))
        pdf.ln(3)
        
        # Dettagli Tecnici
        pdf.section_title('Dettagli Tecnici')
        pdf.field_row('Target', incident.get('target', 'N/A'))
        pdf.field_row('Tipo', incident.get('type', 'N/A'))
        pdf.field_row('Score', incident.get('score', 'N/A'))
        pdf.ln(5)
        
        # Remediation
        pdf.section_title('Remediation')
        pdf.paragraph(incident.get('remediation', 'Nessuna remediation suggerita'))
        pdf.ln(3)
        
        # Notes se presenti
        if incident.get('notes'):
            pdf.section_title('Note')
            pdf.paragraph(incident.get('notes'))
            pdf.ln(3)
        
        # Footer informativo
        pdf.ln(10)
        pdf.set_font('Arial', 'I', 8)
        pdf.set_text_color(100, 100, 100)
        pdf.cell(0, 5, 'Nanobot SOC - Sistema di Investigazione Autonoma', 0, 1, 'C')
        
        # Genera PDF - CONVERTI SEMPRE A BYTES
        logger.info("[PDF Generator] Conversione completata")
        output = pdf.output()
        
        # fpdf2 in Python 3.12+ restituisce bytearray
        if isinstance(output, bytearray):
            pdf_bytes = bytes(output)
        elif isinstance(output, str):
            pdf_bytes = output.encode('latin-1')
        else:
            pdf_bytes = output
            
        logger.info(f"[PDF Generator] PDF generato: {len(pdf_bytes)} bytes")
        
        return pdf_bytes
        
    except Exception as e:
        logger.error(f"[PDF Generator] Errore: {e}", exc_info=True)
        raise


def generate_ciso_pdf(totals: dict, top_ips: list) -> bytes:
    """
    Genera PDF executive report SOC Overview per CISO
    """
    from fpdf import FPDF
    from datetime import datetime
    
    logger.info("[CISO PDF] Generazione PDF executive report")
    
    class CISOPDF(FPDF):
        def header(self):
            self.set_font('Arial', 'B', 18)
            self.set_text_color(0, 102, 204)
            self.cell(0, 12, 'SOC Overview - Executive Report', 0, 1, 'C')
            self.set_font('Arial', '', 10)
            self.set_text_color(100, 100, 100)
            self.cell(0, 6, 'CISO Dashboard - Ultimi 7 giorni', 0, 1, 'C')
            self.ln(8)
        
        def footer(self):
            self.set_y(-15)
            self.set_font('Arial', 'I', 8)
            self.set_text_color(128, 128, 128)
            self.cell(0, 10, f'Nanobot SOC - Pagina {self.page_no()}', 0, 0, 'C')
        
        def section_title(self, title):
            self.set_font('Arial', 'B', 13)
            self.set_text_color(0, 102, 204)
            self.cell(0, 10, title, 0, 1)
            self.set_draw_color(0, 102, 204)
            self.line(10, self.get_y(), 200, self.get_y())
            self.ln(3)
        
        def kpi_row(self, label, value, color=None):
            self.set_font('Arial', 'B', 10)
            if color:
                self.set_text_color(*color)
            else:
                self.set_text_color(0, 0, 0)
            self.cell(60, 8, label + ':', 0, 0)
            self.set_font('Arial', '', 11)
            self.set_text_color(0, 0, 0)
            self.cell(0, 8, str(value), 0, 1)
    
    try:
        pdf = CISOPDF()
        pdf.add_page()
        
        # Data generazione
        pdf.set_font('Arial', 'I', 9)
        pdf.set_text_color(100, 100, 100)
        pdf.cell(0, 5, f"Generato il: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1)
        pdf.ln(8)
        
        # SEZIONE 1: KPI Summary
        pdf.section_title('1. Key Performance Indicators')
        
        pdf.kpi_row('Totale Incidenti', totals.get('total', 0))
        pdf.kpi_row('Critical', totals.get('critical', 0), (239, 68, 68))
        pdf.kpi_row('High', totals.get('high', 0), (249, 115, 22))
        pdf.kpi_row('Medium', totals.get('medium', 0), (234, 179, 8))
        pdf.kpi_row('Low', totals.get('low', 0), (59, 130, 246))
        pdf.kpi_row('Benign', totals.get('benign', 0), (16, 185, 129))
        pdf.kpi_row('Score Medio', f"{totals.get('avg_score', 0):.1f}")
        pdf.ln(5)
        
        # SEZIONE 2: Severity Breakdown
        pdf.section_title('2. Distribuzione Severity')
        
        severity_data = [
            ('CRITICAL', totals.get('critical', 0), (239, 68, 68)),
            ('HIGH', totals.get('high', 0), (249, 115, 22)),
            ('MEDIUM', totals.get('medium', 0), (234, 179, 8)),
            ('LOW', totals.get('low', 0), (59, 130, 246)),
            ('BENIGN', totals.get('benign', 0), (16, 185, 129))
        ]
        
        total = sum(s[1] for s in severity_data)
        for sev, count, color in severity_data:
            pct = (count / total * 100) if total > 0 else 0
            pdf.set_font('Arial', 'B', 10)
            pdf.set_text_color(*color)
            pdf.cell(30, 7, sev, 0, 0)
            pdf.set_font('Arial', '', 10)
            pdf.set_text_color(0, 0, 0)
            pdf.cell(20, 7, str(count), 0, 0)
            pdf.cell(0, 7, f"({pct:.1f}%)", 0, 1)
        pdf.ln(5)
        
        # SEZIONE 3: Top Minacce
        pdf.section_title('3. Top 10 Minacce')
        
        if top_ips:
            # Header tabella
            pdf.set_font('Arial', 'B', 9)
            pdf.set_fill_color(230, 230, 230)
            pdf.cell(10, 7, '#', 1, 0, 'C', True)
            pdf.cell(70, 7, 'IP / Target', 1, 0, 'L', True)
            pdf.cell(30, 7, 'Incidenti', 1, 0, 'C', True)
            pdf.cell(30, 7, 'Max Score', 1, 0, 'C', True)
            pdf.cell(50, 7, 'Severity', 1, 1, 'C', True)
            
            # Righe tabella
            pdf.set_font('Arial', '', 9)
            for i, ip in enumerate(top_ips, 1):
                pdf.cell(10, 6, str(i), 1, 0, 'C')
                pdf.set_font('Courier', '', 9)
                pdf.cell(70, 6, ip['target'][:40], 1, 0, 'L')
                pdf.set_font('Arial', '', 9)
                pdf.cell(30, 6, str(ip['count']), 1, 0, 'C')
                pdf.cell(30, 6, str(ip['max_score']), 1, 0, 'C')
                pdf.cell(50, 6, ip.get('severity', 'N/A'), 1, 1, 'C')
        else:
            pdf.set_font('Arial', 'I', 10)
            pdf.set_text_color(128, 128, 128)
            pdf.cell(0, 10, 'Nessuna minaccia rilevata nel periodo', 0, 1, 'C')
        pdf.ln(5)
        
        # SEZIONE 4: Remediation Status
        pdf.section_title('4. Remediation Status')
        
        pdf.set_font('Arial', '', 10)
        pdf.set_text_color(0, 0, 0)
        pdf.multi_cell(0, 6, 
            "Le azioni di remediation sono gestite dal sistema SOAR (Security Orchestration, "
            "Automation and Response). Per dettagli sulle azioni eseguite, consultare la SOAR Dashboard."
        )
        pdf.ln(5)
        
        # SEZIONE 5: Raccomandazioni
        pdf.section_title('5. Raccomandazioni')
        
        recommendations = []
        if totals.get('critical', 0) > 0:
            recommendations.append(f"- PRIORITA ALTA: {totals['critical']} incidenti CRITICAL richiedono attenzione immediata")
        if totals.get('high', 0) > 5:
            recommendations.append(f"- Investigare trend elevato di incidenti HIGH ({totals['high']} casi)")
        if totals.get('avg_score', 0) > 70:
            recommendations.append(f"- Score medio elevato ({totals['avg_score']:.1f}): valutare rafforzamento difese")
        
        if recommendations:
            pdf.set_font('Arial', '', 10)
            for rec in recommendations:
                pdf.multi_cell(0, 6, rec)
                pdf.ln(2)
        else:
            pdf.set_font('Arial', 'I', 10)
            pdf.set_text_color(16, 185, 129)
            pdf.cell(0, 8, '[OK] Situazione sotto controllo - Nessuna azione urgente richiesta', 0, 1)
        
        # Footer informativo
        pdf.ln(10)
        pdf.set_font('Arial', 'I', 8)
        pdf.set_text_color(100, 100, 100)
        pdf.multi_cell(0, 5,
            "Questo report è generato automaticamente dal sistema Nanobot SOC.\n"
            "Per analisi dettagliate e azioni di remediation, accedere alla dashboard interattiva."
        )
        
        # Genera PDF bytes
        logger.info("[CISO PDF] Conversione completata")
        output = pdf.output()
        
        if isinstance(output, bytearray):
            pdf_bytes = bytes(output)
        elif isinstance(output, str):
            pdf_bytes = output.encode('latin-1')
        else:
            pdf_bytes = output
            
        logger.info(f"[CISO PDF] PDF generato: {len(pdf_bytes)} bytes")
        
        return pdf_bytes
        
    except Exception as e:
        logger.error(f"[CISO PDF] Errore: {e}", exc_info=True)
        raise
