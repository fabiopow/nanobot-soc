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




def generate_ciso_pdf(totals: dict, top_ips: list, incidents_details: list = None) -> bytes:
    """
    Genera PDF executive report SOC Overview per CISO + dettagli operativi per analisti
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
        
        def severity_color(self, severity):
            sev = (severity or '').upper()
            if sev == 'CRITICAL': return (239, 68, 68)
            if sev == 'HIGH': return (249, 115, 22)
            if sev == 'MEDIUM': return (234, 179, 8)
            if sev == 'LOW': return (59, 130, 246)
            if sev == 'BENIGN': return (16, 185, 129)
            return (107, 114, 128)
    
    try:
        pdf = CISOPDF()
        pdf.add_page()
        
        # Data generazione
        pdf.set_font('Arial', 'I', 9)
        pdf.set_text_color(100, 100, 100)
        pdf.cell(0, 5, f"Generato il: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1)
        pdf.ln(8)
        
        # ============================================
        # SEZIONE 1: EXECUTIVE SUMMARY
        # ============================================
        pdf.section_title('1. Executive Summary')
        
        # KPI in formato semplice
        kpi_items = [
            ('Totale Incidenti', totals.get('total', 0), None),
            ('Critical', totals.get('critical', 0), (239, 68, 68)),
            ('High', totals.get('high', 0), (249, 115, 22)),
            ('Medium', totals.get('medium', 0), (234, 179, 8)),
            ('Low', totals.get('low', 0), (59, 130, 246)),
            ('Benign', totals.get('benign', 0), (16, 185, 129)),
            ('Score Medio', f"{totals.get('avg_score', 0):.1f}", None)
        ]
        
        for label, value, color in kpi_items:
            pdf.set_font('Arial', 'B', 10)
            if color:
                pdf.set_text_color(*color)
            else:
                pdf.set_text_color(0, 0, 0)
            pdf.cell(50, 7, f"{label}:", 0, 0)
            pdf.set_font('Arial', '', 11)
            pdf.set_text_color(0, 0, 0)
            pdf.cell(0, 7, str(value), 0, 1)
        
        pdf.ln(3)
        
        # Raccomandazioni
        recommendations = []
        if totals.get('critical', 0) > 0:
            recommendations.append(f"- PRIORITA ALTA: {totals['critical']} incidenti CRITICAL richiedono attenzione immediata")
        if totals.get('high', 0) > 5:
            recommendations.append(f"- Investigare trend elevato incidenti HIGH ({totals['high']} casi)")
        if totals.get('avg_score', 0) > 70:
            recommendations.append(f"- Score medio elevato ({totals['avg_score']:.1f}): valutare rafforzamento difese")
        
        if recommendations:
            pdf.set_font('Arial', 'B', 10)
            pdf.set_text_color(0, 102, 204)
            pdf.cell(0, 6, 'Raccomandazioni:', 0, 1)
            pdf.set_font('Arial', '', 9)
            pdf.set_text_color(0, 0, 0)
            for rec in recommendations:
                pdf.multi_cell(0, 5, rec)
        else:
            pdf.set_font('Arial', 'I', 10)
            pdf.set_text_color(16, 185, 129)
            pdf.cell(0, 6, '[OK] Situazione sotto controllo', 0, 1)
        
        pdf.ln(5)
        
        # ============================================
        # SEZIONE 2: TOP 10 MINACCE
        # ============================================
        pdf.section_title('2. Top 10 Minacce')
        
        if top_ips:
            # Header tabella
            pdf.set_font('Arial', 'B', 9)
            pdf.set_fill_color(230, 230, 230)
            pdf.cell(10, 7, '#', 1, 0, 'C', True)
            pdf.cell(75, 7, 'IP / Target', 1, 0, 'L', True)
            pdf.cell(25, 7, 'Count', 1, 0, 'C', True)
            pdf.cell(25, 7, 'Score', 1, 0, 'C', True)
            pdf.cell(55, 7, 'Severity', 1, 1, 'C', True)
            
            # Righe
            pdf.set_font('Arial', '', 9)
            for i, ip in enumerate(top_ips[:10], 1):
                pdf.cell(10, 6, str(i), 1, 0, 'C')
                pdf.set_font('Courier', '', 8)
                pdf.cell(75, 6, str(ip['target'])[:40], 1, 0, 'L')
                pdf.set_font('Arial', '', 9)
                pdf.cell(25, 6, str(ip['count']), 1, 0, 'C')
                pdf.cell(25, 6, str(ip['max_score']), 1, 0, 'C')
                pdf.set_text_color(*pdf.severity_color(ip.get('severity', '')))
                pdf.cell(55, 6, str(ip.get('severity', 'N/A')), 1, 1, 'C')
                pdf.set_text_color(0, 0, 0)
        else:
            pdf.set_font('Arial', 'I', 10)
            pdf.set_text_color(128, 128, 128)
            pdf.cell(0, 10, 'Nessuna minaccia rilevata', 0, 1, 'C')
        
        # ============================================
        # SEZIONE 3: DETTAGLIO INCIDENTI (per analisti)
        # ============================================
        if incidents_details:
            severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'BENIGN': 4, 'FALSE_POSITIVE': 5}
            sorted_incidents = sorted(
                incidents_details,
                key=lambda x: (severity_order.get(x.get('classification', '').upper(), 99), -x.get('score', 0))
            )
            
            actionable = [i for i in sorted_incidents if i.get('classification', '').upper() not in ['BENIGN', 'FALSE_POSITIVE']]
            
            if actionable:
                pdf.add_page()
                pdf.section_title('3. Dettaglio Incidenti - Azioni Richieste')
                
                pdf.set_font('Arial', 'I', 9)
                pdf.set_text_color(100, 100, 100)
                pdf.cell(0, 5, f'{len(actionable)} incidenti richiedono investigazione', 0, 1)
                pdf.ln(3)
                
                for inc in actionable:
                    if pdf.get_y() > 230:
                        pdf.add_page()
                    
                    classification = inc.get('classification', 'N/A').upper()
                    
                    # Header colorato
                    pdf.set_fill_color(*pdf.severity_color(classification))
                    pdf.set_text_color(255, 255, 255)
                    pdf.set_font('Arial', 'B', 11)
                    pdf.cell(0, 8, f"  [{classification}] {inc.get('id', 'N/A')}", 1, 1, 'L', True)
                    pdf.set_text_color(0, 0, 0)
                    
                    # Info base su una riga
                    pdf.set_font('Arial', 'B', 9)
                    target = str(inc.get('target', 'N/A'))
                    score = str(inc.get('score', 0))
                    date = str(inc.get('created', 'N/A'))[:16]
                    
                    pdf.cell(0, 6, f"Target: {target} | Score: {score} | Data: {date}", 0, 1)
                    
                    # Sommario
                    summary = inc.get('summary') or inc.get('description') or ''
                    if summary:
                        pdf.set_font('Arial', 'B', 9)
                        pdf.cell(0, 5, 'Sommario:', 0, 1)
                        pdf.set_font('Arial', '', 9)
                        pdf.multi_cell(0, 5, f"  {summary[:400]}")
                    
                    # Root cause
                    root_cause = inc.get('root_cause') or ''
                    if root_cause:
                        pdf.set_font('Arial', 'B', 9)
                        pdf.cell(0, 5, 'Root Cause:', 0, 1)
                        pdf.set_font('Arial', '', 9)
                        pdf.multi_cell(0, 5, f"  {root_cause[:400]}")
                    
                    # Assets
                    assets = inc.get('assets', [])
                    if assets:
                        pdf.set_font('Arial', 'B', 9)
                        pdf.cell(0, 5, 'Asset Coinvolti:', 0, 1)
                        pdf.set_font('Courier', '', 8)
                        pdf.set_text_color(0, 102, 204)
                        assets_str = ', '.join(str(a) for a in assets[:8])
                        pdf.multi_cell(0, 5, f"  {assets_str[:200]}")
                        pdf.set_text_color(0, 0, 0)
                    
                    # Alerts
                    alerts = inc.get('alerts', [])
                    if alerts:
                        pdf.set_font('Arial', 'B', 9)
                        pdf.cell(0, 5, f'Alert Correlati ({len(alerts)}):', 0, 1)
                        pdf.set_font('Arial', '', 8)
                        pdf.set_text_color(239, 68, 68)
                        alerts_str = ', '.join(str(a) for a in alerts[:5])
                        pdf.multi_cell(0, 4, f"  {alerts_str[:250]}")
                        pdf.set_text_color(0, 0, 0)
                    
                    # Remediation
                    remediation = inc.get('remediation') or ''
                    if remediation:
                        pdf.set_font('Arial', 'B', 9)
                        pdf.set_fill_color(255, 245, 230)
                        pdf.cell(0, 5, 'Remediation Suggerita:', 0, 1)
                        pdf.set_font('Arial', '', 9)
                        pdf.multi_cell(0, 5, f"  {remediation[:500]}")
                    
                    # Suggestions
                    suggestions = inc.get('suggestions', [])
                    if suggestions:
                        pdf.set_font('Arial', 'B', 9)
                        pdf.cell(0, 5, f'Azioni Immediate ({len(suggestions)}):', 0, 1)
                        pdf.set_font('Arial', '', 8)
                        for s in suggestions[:3]:
                            action = s.get('action', 'N/A')
                            target = s.get('target', 'N/A')
                            reason = s.get('reason', '')[:150]
                            pdf.multi_cell(0, 4, f"  > {action} su {target}: {reason}")
                    
                    pdf.ln(3)
                    pdf.set_draw_color(200, 200, 200)
                    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
                    pdf.ln(3)
        
        # ============================================
        # SEZIONE 4: REMEDIATION STATUS
        # ============================================
        pdf.add_page()
        pdf.section_title('4. Remediation Status')
        pdf.set_font('Arial', '', 10)
        pdf.multi_cell(0, 6, 
            "Le azioni di remediation sono gestite dal sistema SOAR (Security Orchestration, "
            "Automation and Response). Per dettagli sulle azioni eseguite, consultare la SOAR Dashboard."
        )
        
        # Footer
        pdf.ln(10)
        pdf.set_font('Arial', 'I', 8)
        pdf.set_text_color(100, 100, 100)
        footer = "Questo report e generato automaticamente dal sistema Nanobot SOC. "
        footer += "Per analisi dettagliate e azioni di remediation, accedere alla dashboard interattiva: "
        footer += "http://localhost:8000/auto-investigate/incidents"
        pdf.multi_cell(0, 5, footer)
        
        # Genera PDF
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
