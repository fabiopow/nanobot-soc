#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
📄 PHISHING PDF REPORT GENERATOR
═══════════════════════════════════════════════════════════════
Genera report PDF forensi con tutti i dettagli dell'analisi.
Usa fpdf2 (già nei requirements).
═══════════════════════════════════════════════════════════════
"""

import logging
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional

logger = logging.getLogger("phishing_report")

EVIDENCE_DIR = Path('/opt/nanobot/data/phishing_evidence')
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)


class PDFReportGenerator:
    """Generatore report PDF phishing"""
    
    def generate(self, analysis: Dict, screenshot_path: Optional[str] = None) -> Optional[Dict]:
        """
        Genera report PDF dall'analisi.
        
        Args:
            analysis: Dict completo dell'analisi phishing
            screenshot_path: Path opzionale allo screenshot
        
        Returns:
            Dict con path PDF e metadata
        """
        try:
            from fpdf import FPDF
            
            # Genera filename
            url = analysis.get('input', {}).get('url', 'unknown')
            url_hash = hashlib.md5(url.encode()).hexdigest()[:8]
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"report_{timestamp}_{url_hash}.pdf"
            filepath = EVIDENCE_DIR / filename
            
            scoring = analysis.get('scoring', {})
            enrichment = analysis.get('enrichment', {})
            
            # Crea PDF
            pdf = FPDF()
            pdf.add_page()
            pdf.set_auto_page_break(auto=True, margin=15)
            
            # Header
            pdf.set_font('Arial', 'B', 20)
            pdf.set_text_color(220, 53, 69)
            pdf.cell(0, 15, 'PHISHING ANALYSIS REPORT', 0, 1, 'C')
            
            pdf.set_font('Arial', '', 10)
            pdf.set_text_color(100, 100, 100)
            pdf.cell(0, 6, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1, 'C')
            pdf.ln(10)
            
            # Target
            pdf.set_font('Arial', 'B', 14)
            pdf.set_text_color(0, 0, 0)
            pdf.cell(0, 10, 'TARGET', 0, 1)
            pdf.set_font('Arial', '', 11)
            pdf.cell(0, 7, f"URL: {url}", 0, 1)
            
            email = analysis.get('input', {}).get('email', '')
            if email:
                pdf.cell(0, 7, f"Email: {email}", 0, 1)
            pdf.ln(5)
            
            # Verdetto (box colorato)
            pdf.set_font('Arial', 'B', 14)
            verdict = scoring.get('verdict', 'UNKNOWN')
            score = scoring.get('score', 0)
            
            if verdict == 'PHISHING':
                pdf.set_fill_color(220, 53, 69)
                pdf.set_text_color(255, 255, 255)
            elif verdict == 'SUSPICIOUS':
                pdf.set_fill_color(255, 193, 7)
                pdf.set_text_color(0, 0, 0)
            else:
                pdf.set_fill_color(40, 167, 69)
                pdf.set_text_color(255, 255, 255)
            
            pdf.cell(0, 15, f"VERDETTO: {verdict} ({score}/100)", 1, 1, 'C', True)
            pdf.set_text_color(0, 0, 0)
            pdf.ln(5)
            
            # Fattori scoring
            pdf.set_font('Arial', 'B', 12)
            pdf.cell(0, 10, 'FATTORI RILEVATI', 0, 1)
            pdf.set_font('Arial', '', 10)
            
            factors = scoring.get('factors', [])
            if factors:
                for f in factors:
                    pdf.cell(0, 6, f"  • {f}", 0, 1)
            else:
                pdf.cell(0, 6, "  Nessun fattore rilevato", 0, 1)
            pdf.ln(5)
            
            # Enrichment
            if enrichment:
                pdf.set_font('Arial', 'B', 12)
                pdf.cell(0, 10, 'ENRICHMENT DETAILS', 0, 1)
                pdf.set_font('Arial', '', 10)
                
                if enrichment.get('domain_age_days') is not None:
                    pdf.cell(0, 6, f"  Domain Age: {enrichment['domain_age_days']} giorni", 0, 1)
                
                if enrichment.get('registrar'):
                    pdf.cell(0, 6, f"  Registrar: {enrichment['registrar']}", 0, 1)
                
                if enrichment.get('tls_valid'):
                    pdf.cell(0, 6, f"  TLS: Valido (issuer: {enrichment.get('tls_issuer', 'N/A')})", 0, 1)
                
                if enrichment.get('geo_country'):
                    pdf.cell(0, 6, f"  Country: {enrichment['geo_country']}", 0, 1)
                
                if enrichment.get('asn_risk'):
                    pdf.cell(0, 6, f"  ASN Risk: {enrichment['asn_risk']}", 0, 1)
                
                enrich_factors = enrichment.get('factors', [])
                if enrich_factors:
                    pdf.ln(3)
                    pdf.set_font('Arial', 'B', 10)
                    pdf.cell(0, 6, "  Fattori Enrichment:", 0, 1)
                    pdf.set_font('Arial', '', 10)
                    for f in enrich_factors:
                        pdf.cell(0, 6, f"    • {f}", 0, 1)
                
                pdf.ln(5)
            
            # Screenshot (se disponibile)
            if screenshot_path and Path(screenshot_path).exists():
                pdf.add_page()
                pdf.set_font('Arial', 'B', 14)
                pdf.cell(0, 10, 'SCREENSHOT EVIDENZA', 0, 1)
                
                try:
                    # Adatta immagine alla pagina
                    pdf.image(screenshot_path, x=10, y=30, w=190)
                except Exception as img_err:
                    pdf.set_font('Arial', '', 10)
                    pdf.cell(0, 6, f"Errore inserimento immagine: {img_err}", 0, 1)
            
            # Footer
            pdf.set_y(-15)
            pdf.set_font('Arial', 'I', 8)
            pdf.set_text_color(128, 128, 128)
            pdf.cell(0, 10, f'Nanobot Anti-Phishing Engine - {datetime.now().strftime("%Y-%m-%d")}', 0, 0, 'C')
            
            # Salva PDF
            pdf.output(str(filepath))
            
            logger.info(f"[PDF-REPORT] Generato: {filename}")
            
            return {
                'path': str(filepath),
                'filename': filename,
                'size': filepath.stat().st_size,
                'success': True
            }
            
        except ImportError:
            logger.error("[PDF-REPORT] fpdf2 non installato")
            return {'success': False, 'error': 'fpdf2 non installato'}
        except Exception as e:
            logger.error(f"[PDF-REPORT] Errore: {e}", exc_info=True)
            return {'success': False, 'error': str(e)}
    
    def list_reports(self, limit: int = 50) -> list:
        """Lista report PDF disponibili"""
        reports = []
        for f in sorted(EVIDENCE_DIR.glob('report_*.pdf'), reverse=True)[:limit]:
            reports.append({
                'filename': f.name,
                'path': str(f),
                'size': f.stat().st_size,
                'created': datetime.fromtimestamp(f.stat().st_mtime).isoformat()
            })
        return reports


# Singleton
_generator_instance = None

def get_pdf_generator() -> PDFReportGenerator:
    global _generator_instance
    if _generator_instance is None:
        _generator_instance = PDFReportGenerator()
    return _generator_instance
