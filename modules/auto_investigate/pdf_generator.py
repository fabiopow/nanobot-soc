"""
PDF Generator: genera report professionali in formato PDF
Usa fpdf2 (più leggero e affidabile di weasyprint)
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
