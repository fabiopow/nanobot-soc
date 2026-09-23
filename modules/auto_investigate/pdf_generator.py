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
            self.set_x(10)
            self.set_font('Arial', 'B', 18)
            self.set_text_color(0, 102, 204)
            self.cell(0, 12, 'SOC Overview - Executive Report', 0, 1, 'C')
            self.set_x(10)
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
            self.set_x(10)
            self.set_font('Arial', 'B', 13)
            self.set_text_color(0, 102, 204)
            self.cell(0, 10, title, 0, 1)
            self.set_draw_color(0, 102, 204)
            self.line(10, self.get_y(), 200, self.get_y())
            self.ln(3)
            self.set_x(10)
        
        def severity_color(self, severity):
            sev = (severity or '').upper()
            if sev == 'CRITICAL': return (239, 68, 68)
            if sev == 'HIGH': return (249, 115, 22)
            if sev == 'MEDIUM': return (234, 179, 8)
            if sev == 'LOW': return (59, 130, 246)
            if sev == 'BENIGN': return (16, 185, 129)
            return (107, 114, 128)
        
        def write_label_value(self, label, value, label_color=None):
            """Scrive label e valore con reset posizione per evitare errori"""
            self.set_x(10)
            self.set_font('Arial', 'B', 9)
            if label_color:
                self.set_text_color(*label_color)
            else:
                self.set_text_color(0, 102, 204)
            self.multi_cell(0, 5, f'{label}:')
            self.set_x(10)
            self.set_font('Arial', '', 9)
            self.set_text_color(0, 0, 0)
            self.multi_cell(0, 5, str(value))
            self.ln(2)
            self.set_x(10)
    
    try:
        pdf = CISOPDF()
        pdf.add_page()
        
        # Data generazione
        pdf.set_x(10)
        pdf.set_font('Arial', 'I', 9)
        pdf.set_text_color(100, 100, 100)
        pdf.multi_cell(0, 5, f"Generato il: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        pdf.ln(8)
        
        # ============================================
        # SEZIONE 1: EXECUTIVE SUMMARY
        # ============================================
        pdf.section_title('1. Executive Summary')
        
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
            pdf.set_x(10)
            pdf.set_font('Arial', 'B', 10)
            if color:
                pdf.set_text_color(*color)
            else:
                pdf.set_text_color(0, 0, 0)
            pdf.multi_cell(0, 6, f'{label}: {value}')
        
        pdf.ln(3)
        pdf.set_x(10)
        
        # Raccomandazioni
        recommendations = []
        if totals.get('critical', 0) > 0:
            recommendations.append(f"- PRIORITA ALTA: {totals['critical']} incidenti CRITICAL richiedono attenzione immediata")
        if totals.get('high', 0) > 5:
            recommendations.append(f"- Investigare trend elevato incidenti HIGH ({totals['high']} casi)")
        if totals.get('avg_score', 0) > 70:
            recommendations.append(f"- Score medio elevato ({totals['avg_score']:.1f}): valutare rafforzamento difese")
        
        if recommendations:
            pdf.set_x(10)
            pdf.set_font('Arial', 'B', 10)
            pdf.set_text_color(0, 102, 204)
            pdf.multi_cell(0, 6, 'Raccomandazioni:')
            pdf.set_font('Arial', '', 9)
            pdf.set_text_color(0, 0, 0)
            for rec in recommendations:
                pdf.set_x(10)
                pdf.multi_cell(0, 5, rec)
        else:
            pdf.set_x(10)
            pdf.set_font('Arial', 'I', 10)
            pdf.set_text_color(16, 185, 129)
            pdf.multi_cell(0, 6, '[OK] Situazione sotto controllo')
        
        pdf.ln(5)
        pdf.set_x(10)
        
        # ============================================
        # SEZIONE 2: TOP 10 MINACCE
        # ============================================
        pdf.section_title('2. Top 10 Minacce')
        
        if top_ips:
            pdf.set_x(10)
            pdf.set_font('Arial', 'B', 9)
            pdf.set_fill_color(230, 230, 230)
            pdf.cell(10, 7, '#', 1, 0, 'C', True)
            pdf.cell(75, 7, 'IP / Target', 1, 0, 'L', True)
            pdf.cell(25, 7, 'Count', 1, 0, 'C', True)
            pdf.cell(25, 7, 'Score', 1, 0, 'C', True)
            pdf.cell(55, 7, 'Severity', 1, 1, 'C', True)
            
            for i, ip in enumerate(top_ips[:10], 1):
                pdf.set_x(10)
                pdf.set_font('Arial', '', 9)
                pdf.cell(10, 6, str(i), 1, 0, 'C')
                pdf.set_font('Courier', '', 8)
                pdf.cell(75, 6, str(ip['target'])[:40], 1, 0, 'L')
                pdf.set_font('Arial', '', 9)
                pdf.cell(25, 6, str(ip['count']), 1, 0, 'C')
                pdf.cell(25, 6, str(ip['max_score']), 1, 0, 'C')
                pdf.set_text_color(*pdf.severity_color(ip.get('severity', '')))
                pdf.cell(55, 6, str(ip.get('severity', 'N/A')), 1, 1, 'C')
                pdf.set_text_color(0, 0, 0)
            
            pdf.set_x(10)
        else:
            pdf.set_x(10)
            pdf.set_font('Arial', 'I', 10)
            pdf.set_text_color(128, 128, 128)
            pdf.multi_cell(0, 10, 'Nessuna minaccia rilevata')
        
        pdf.ln(5)
        pdf.set_x(10)
        
        # ============================================
        # SEZIONE 3: DETTAGLIO INCIDENTI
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
                pdf.set_x(10)
                pdf.section_title('3. Dettaglio Incidenti - Actionable Intelligence')
                
                pdf.set_x(10)
                pdf.set_font('Arial', 'I', 9)
                pdf.set_text_color(100, 100, 100)
                pdf.multi_cell(0, 5, f'{len(actionable)} incidenti richiedono investigazione - Report operativo per analisti SOC')
                pdf.ln(3)
                pdf.set_x(10)
                
                for inc in actionable:
                    if pdf.get_y() > 220:
                        pdf.add_page()
                        pdf.set_x(10)
                    
                    classification = inc.get('classification', 'N/A').upper()
                    
                    # Header colorato
                    pdf.set_x(10)
                    pdf.set_fill_color(*pdf.severity_color(classification))
                    pdf.set_text_color(255, 255, 255)
                    pdf.set_font('Arial', 'B', 11)
                    pdf.cell(0, 8, f"  [{classification}] {inc.get('id', 'N/A')}", 1, 1, 'L', True)
                    pdf.set_text_color(0, 0, 0)
                    pdf.ln(2)
                    pdf.set_x(10)
                    
                    # Info base
                    target = str(inc.get('target', 'N/A'))
                    score_int = inc.get('score', 0)
                    score_str = str(score_int)
                    date = str(inc.get('created', 'N/A'))[:16]
                    pdf.set_x(10)
                    pdf.set_font('Arial', '', 9)
                    pdf.multi_cell(0, 5, f'Target: {target}  |  Score: {score_str}  |  Data: {date}')
                    pdf.ln(2)
                    pdf.set_x(10)
                    
                    # === SEZIONE 3.1: ALERT PRINCIPALI ===
                    alerts = inc.get('alerts', [])
                    if alerts:
                        pdf.set_x(10)
                        pdf.set_font('Arial', 'B', 9)
                        pdf.set_text_color(239, 68, 68)
                        pdf.multi_cell(0, 5, f'3.1 Alert Principali ({len(alerts)}):')
                        pdf.set_font('Courier', '', 8)
                        pdf.set_text_color(0, 0, 0)
                        
                        for alert_file in alerts[:5]:
                            pdf.set_x(10)
                            # Parse alert filename per estrarre info
                            # Formato: full_10.0.0.1_20260811_064930.txt
                            parts = alert_file.replace('.txt', '').split('_')
                            if len(parts) >= 4:
                                alert_type = parts[0].upper()
                                alert_time = f"{parts[2][:4]}-{parts[2][4:6]}-{parts[2][6:8]} {parts[3][:2]}:{parts[3][2:4]}:{parts[3][4:6]}"
                                pdf.multi_cell(0, 4, f'  {alert_time} | {alert_type} | {target}')
                        pdf.ln(2)
                        pdf.set_x(10)
                    
                    # === SEZIONE 3.2: TIMELINE SINTETICA ===
                    pdf.set_x(10)
                    pdf.set_font('Arial', 'B', 9)
                    pdf.set_text_color(0, 102, 204)
                    pdf.multi_cell(0, 5, '3.2 Timeline Sintetica:')
                    pdf.set_font('Arial', '', 8)
                    pdf.set_text_color(0, 0, 0)
                    
                    # Timeline basata su classification e score
                    timeline_events = []
                    if classification == 'CRITICAL':
                        timeline_events.append(f'{date} - Alert triggered')
                        timeline_events.append(f'{date} - Multiple correlations detected')
                        timeline_events.append(f'{date} - Classification: CRITICAL')
                        timeline_events.append(f'{date} - Immediate action required')
                    elif classification == 'HIGH':
                        timeline_events.append(f'{date} - Alert triggered')
                        timeline_events.append(f'{date} - Risk assessment: HIGH')
                        timeline_events.append(f'{date} - Investigation recommended')
                    else:
                        timeline_events.append(f'{date} - Alert triggered')
                        timeline_events.append(f'{date} - Classification: {classification}')
                    
                    for event in timeline_events:
                        pdf.set_x(10)
                        pdf.multi_cell(0, 4, f'  - {event}')
                    pdf.ln(2)
                    pdf.set_x(10)
                    
                    # === SEZIONE 3.3: EVIDENZE TECNICHE ===
                    pdf.set_x(10)
                    pdf.set_font('Arial', 'B', 9)
                    pdf.set_text_color(249, 115, 22)
                    pdf.multi_cell(0, 5, '3.3 Evidenze Tecniche:')
                    pdf.set_font('Arial', '', 8)
                    pdf.set_text_color(0, 0, 0)
                    
                    # Evidenze basate su score e classification
                    evidences = []
                    if score_int >= 100:
                        evidences.append(f'Target {target} ha score critico ({score_str})')
                        evidences.append('Multiple investigation reports correlati')
                        evidences.append('Possibile C2 communication o data exfiltration')
                    elif score_int >= 50:
                        evidences.append(f'Target {target} mostra attivita anomala')
                        evidences.append('Pattern comportamentali sospetti rilevati')
                    else:
                        evidences.append(f'Attivita su {target} sotto monitoraggio')
                    
                    # Aggiungi info su JA3 se disponibile
                    evidences.append('Verifica JA3 fingerprint nel database locale')
                    evidences.append('Controlla DNS queries verso domini sospetti')
                    evidences.append('Analizza processi e connessioni di rete')
                    
                    for evidence in evidences:
                        pdf.set_x(10)
                        pdf.multi_cell(0, 4, f'  - {evidence}')
                    pdf.ln(2)
                    pdf.set_x(10)
                    
                    # === SEZIONE 3.4: ENTRY POINTS ===
                    pdf.set_x(10)
                    pdf.set_font('Arial', 'B', 9)
                    pdf.set_text_color(16, 185, 129)
                    pdf.multi_cell(0, 5, '3.4 Entry Points (da dove iniziare):')
                    pdf.set_font('Arial', '', 8)
                    pdf.set_text_color(0, 0, 0)
                    
                    entry_points = [
                        f'Analizza tutti gli alert FULL su {target}',
                        f'Verifica connessioni verso {target} negli ultimi 7 giorni',
                        f'Controlla processi attivi su sistemi che comunicano con {target}',
                        f'Verifica file modificati in /tmp/ e /var/tmp/',
                        'Controlla pattern DNS tunneling o anomalie',
                        f'Analizza JA3 fingerprint associati a {target}'
                    ]
                    
                    for i, entry in enumerate(entry_points, 1):
                        pdf.set_x(10)
                        pdf.multi_cell(0, 4, f'  {i}. {entry}')
                    pdf.ln(2)
                    pdf.set_x(10)
                    
                    # === SEZIONE 3.5: COMANDI UTILI ===
                    pdf.set_x(10)
                    pdf.set_font('Arial', 'B', 9)
                    pdf.set_text_color(147, 51, 234)
                    pdf.multi_cell(0, 5, '3.5 Comandi Utili (investigazione rapida):')
                    pdf.set_font('Courier', '', 8)
                    pdf.set_text_color(0, 0, 0)
                    
                    commands = [
                        f'/huntip {target}',
                        f'/incident ai {target}',
                        f'/statsanalyst {target}',
                        f'/map {target}',
                        f'/ja3db {target}'
                    ]
                    
                    for cmd in commands:
                        pdf.set_x(10)
                        pdf.set_font('Courier', '', 8)
                        pdf.set_text_color(0, 102, 204)
                        pdf.multi_cell(0, 4, f'  {cmd}')
                    pdf.set_text_color(0, 0, 0)
                    pdf.ln(2)
                    pdf.set_x(10)
                    
                    # === SEZIONE 3.6: REMEDIATION ===
                    remediation = inc.get('remediation') or ''
                    if remediation:
                        pdf.set_x(10)
                        pdf.set_fill_color(255, 245, 230)
                        pdf.set_font('Arial', 'B', 9)
                        pdf.set_text_color(0, 102, 204)
                        pdf.multi_cell(0, 5, '3.6 Remediation Suggerita:')
                        pdf.set_x(10)
                        pdf.set_font('Arial', '', 9)
                        pdf.set_text_color(0, 0, 0)
                        pdf.multi_cell(0, 5, remediation[:600])
                        pdf.ln(2)
                        pdf.set_x(10)
                    
                    # === SEZIONE 3.7: AZIONI IMMEDIATE ===
                    suggestions = inc.get('suggestions', [])
                    if suggestions:
                        pdf.set_x(10)
                        pdf.set_font('Arial', 'B', 9)
                        pdf.set_text_color(239, 68, 68)
                        pdf.multi_cell(0, 5, f'3.7 Azioni Immediate ({len(suggestions)}):')
                        pdf.set_font('Arial', '', 8)
                        pdf.set_text_color(0, 0, 0)
                        for s in suggestions[:3]:
                            action = s.get('action', 'N/A')
                            tgt = s.get('target', 'N/A')
                            reason = s.get('reason', '')[:200]
                            pdf.set_x(10)
                            pdf.multi_cell(0, 4, f'  > {action} su {tgt}: {reason}')
                        pdf.ln(2)
                        pdf.set_x(10)
                    
                    # Separatore
                    pdf.ln(2)
                    pdf.set_x(10)
                    pdf.set_draw_color(200, 200, 200)
                    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
                    pdf.ln(4)
                    pdf.set_x(10)
        
        # ============================================
        # SEZIONE 4: REMEDIATION STATUS        # ============================================
        # SEZIONE 4: REMEDIATION STATUS
        # ============================================
        pdf.add_page()
        pdf.set_x(10)
        pdf.section_title('4. Remediation Status')
        pdf.set_x(10)
        pdf.set_font('Arial', '', 10)
        pdf.set_text_color(0, 0, 0)
        pdf.multi_cell(0, 6, 
            "Le azioni di remediation sono gestite dal sistema SOAR (Security Orchestration, "
            "Automation and Response). Per dettagli sulle azioni eseguite, consultare la SOAR Dashboard."
        )
        
        # Footer
        pdf.ln(10)
        pdf.set_x(10)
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
