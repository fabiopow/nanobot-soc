"""
PDF Generator: genera report professionali in formato PDF
"""
import os
import io
import base64
from datetime import datetime
from typing import Dict, Optional
import logging

logger = logging.getLogger(__name__)

try:
    from weasyprint import HTML, CSS
    import matplotlib
    matplotlib.use('Agg')  # Backend non-interattivo
    import matplotlib.pyplot as plt
    PDF_AVAILABLE = True
except ImportError as e:
    logger.warning(f"[PDF Generator] Dipendenze mancanti: {e}")
    PDF_AVAILABLE = False


def generate_breakdown_chart(breakdown: Dict) -> str:
    """
    Genera grafico a barre orizzontali per breakdown score.
    Ritorna base64 encoded PNG.
    """
    if not PDF_AVAILABLE:
        return ""
    
    try:
        # Prepara dati
        categories = []
        values = []
        max_values = []
        colors = []
        
        breakdown_items = [
            ('Severity', breakdown.get('severity', 0), 30, '#ef4444'),
            ('Risk', breakdown.get('risk', 0), 25, '#f97316'),
            ('Instability', breakdown.get('instability', 0), 20, '#eab308'),
            ('PSI', breakdown.get('psi', 0), 15, '#3b82f6'),
            ('UBA', breakdown.get('uba', 0), 10, '#10b981'),
            ('JA3', breakdown.get('ja3', 0), 10, '#8b5cf6'),
            ('DNS', breakdown.get('dns', 0), 5, '#ec4899'),
            ('Correlations', breakdown.get('correlations', 0), 5, '#06b6d4'),
            ('Response', breakdown.get('response_time', 0), 5, '#14b8a6'),
        ]
        
        for name, value, max_val, color in breakdown_items:
            categories.append(name)
            values.append(value)
            max_values.append(max_val)
            colors.append(color)
        
        # Crea grafico
        fig, ax = plt.subplots(figsize=(10, 6))
        fig.patch.set_facecolor('#0d1117')
        ax.set_facecolor('#161b22')
        
        y_pos = range(len(categories))
        
        # Barre massimo (grigie)
        ax.barh(y_pos, max_values, color='#21262d', height=0.6, label='Max')
        
        # Barre attuali (colorate)
        bars = ax.barh(y_pos, values, color=colors, height=0.6)
        
        # Aggiungi valori sulle barre
        for i, (bar, value, max_val) in enumerate(zip(bars, values, max_values)):
            width = bar.get_width()
            label = f'{value}/{max_val}'
            ax.text(width + 0.5, bar.get_y() + bar.get_height()/2, 
                   label, va='center', ha='left', color='white', fontsize=9)
        
        # Configurazione assi
        ax.set_yticks(y_pos)
        ax.set_yticklabels(categories, color='white', fontsize=10)
        ax.set_xlabel('Punteggio', color='white', fontsize=11)
        ax.set_title('Breakdown Score', color='white', fontsize=14, fontweight='bold', pad=20)
        
        # Rimuovi bordi
        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)
        ax.spines['bottom'].set_color('#30363d')
        ax.spines['left'].set_color('#30363d')
        
        # Tick labels
        ax.tick_params(colors='white', axis='both')
        ax.xaxis.label.set_color('white')
        
        plt.tight_layout()
        
        # Salva in buffer base64
        buf = io.BytesIO()
        plt.savefig(buf, format='png', dpi=150, bbox_inches='tight', 
                   facecolor='#0d1117', edgecolor='none')
        buf.seek(0)
        img_base64 = base64.b64encode(buf.getvalue()).decode('utf-8')
        plt.close()
        
        return img_base64
        
    except Exception as e:
        logger.error(f"[PDF Generator] Errore generazione grafico: {e}")
        return ""


def generate_timeline_chart(timeline: list) -> str:
    """
    Genera timeline visuale per eventi.
    Ritorna base64 encoded PNG.
    """
    if not PDF_AVAILABLE or not timeline:
        return ""
    
    try:
        fig, ax = plt.subplots(figsize=(10, max(3, len(timeline) * 0.5)))
        fig.patch.set_facecolor('#0d1117')
        ax.set_facecolor('#161b22')
        
        # Prepara dati
        events = []
        times = []
        severities = []
        
        for i, event in enumerate(timeline[:10]):  # Max 10 eventi
            events.append(f"{event.get('event', 'N/A')}\n{event.get('target', '')}")
            times.append(i)
            
            severity = event.get('severity', 'info')
            color_map = {
                'critical': '#ef4444',
                'high': '#f97316',
                'medium': '#eab308',
                'low': '#3b82f6',
                'info': '#6b7280'
            }
            severities.append(color_map.get(severity, '#6b7280'))
        
        # Disegna timeline
        ax.scatter(times, [0] * len(times), c=severities, s=200, zorder=2)
        ax.plot(times, [0] * len(times), 'k-', linewidth=2, alpha=0.3, zorder=1)
        
        # Aggiungi label eventi
        for i, (time, event, severity) in enumerate(zip(times, events, severities)):
            ax.annotate(event, (time, 0), xytext=(0, 20),
                       textcoords='offset points', ha='center',
                       fontsize=8, color='white',
                       arrowprops=dict(arrowstyle='->', color=severity, lw=1.5))
        
        # Configurazione
        ax.set_xlim(-0.5, len(times) - 0.5)
        ax.set_ylim(-1, 1)
        ax.axis('off')
        ax.set_title('Timeline Eventi', color='white', fontsize=14, 
                    fontweight='bold', pad=20)
        
        plt.tight_layout()
        
        # Salva in buffer base64
        buf = io.BytesIO()
        plt.savefig(buf, format='png', dpi=150, bbox_inches='tight',
                   facecolor='#0d1117', edgecolor='none')
        buf.seek(0)
        img_base64 = base64.b64encode(buf.getvalue()).decode('utf-8')
        plt.close()
        
        return img_base64
        
    except Exception as e:
        logger.error(f"[PDF Generator] Errore generazione timeline: {e}")
        return ""


def generate_pdf_report(incident: Dict) -> Optional[bytes]:
    """
    Genera report PDF professionale per un incidente.
    
    Args:
        incident: Dizionario con dati incidente
        
    Returns:
        bytes del PDF o None se errore
    """
    if not PDF_AVAILABLE:
        logger.error("[PDF Generator] WeasyPrint non disponibile")
        return None
    
    try:
        # Genera grafici
        breakdown_chart = generate_breakdown_chart(incident.get('breakdown', {}))
        timeline_chart = generate_timeline_chart(incident.get('timeline', []))
        
        # Template HTML
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <style>
        @page {{
            size: A4;
            margin: 2cm;
            @bottom-center {{
                content: "Pagina " counter(page) " di " counter(pages);
                font-size: 9pt;
                color: #6b7280;
            }}
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            color: #e2e8f0;
            background: #0d1117;
            line-height: 1.6;
        }}
        
        .header {{
            border-bottom: 3px solid #58a6ff;
            padding-bottom: 20px;
            margin-bottom: 30px;
        }}
        
        .header h1 {{
            color: #58a6ff;
            margin: 0 0 10px 0;
            font-size: 28pt;
        }}
        
        .header .subtitle {{
            color: #8b949e;
            font-size: 11pt;
        }}
        
        .classification-badge {{
            display: inline-block;
            padding: 8px 20px;
            border-radius: 6px;
            font-weight: bold;
            font-size: 14pt;
            text-transform: uppercase;
            margin: 10px 0;
        }}
        
        .badge-CRITICAL {{ background: #ef4444; color: white; }}
        .badge-HIGH {{ background: #f97316; color: white; }}
        .badge-MEDIUM {{ background: #eab308; color: black; }}
        .badge-LOW {{ background: #3b82f6; color: white; }}
        .badge-BENIGN {{ background: #10b981; color: white; }}
        
        .score-hero {{
            background: linear-gradient(135deg, #1e3a8a 0%, #161b22 100%);
            border: 2px solid #58a6ff;
            border-radius: 12px;
            padding: 30px;
            text-align: center;
            margin: 20px 0;
        }}
        
        .score-value {{
            font-size: 48pt;
            font-weight: bold;
            color: #58a6ff;
            margin: 0;
        }}
        
        .score-label {{
            color: #8b949e;
            font-size: 12pt;
            margin-top: 5px;
        }}
        
        .section {{
            margin: 25px 0;
            page-break-inside: avoid;
        }}
        
        .section h2 {{
            color: #58a6ff;
            border-bottom: 2px solid #30363d;
            padding-bottom: 8px;
            font-size: 16pt;
            margin-bottom: 15px;
        }}
        
        .info-grid {{
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 15px;
            margin: 15px 0;
        }}
        
        .info-item {{
            background: #161b22;
            padding: 12px;
            border-radius: 6px;
            border-left: 3px solid #58a6ff;
        }}
        
        .info-label {{
            color: #8b949e;
            font-size: 9pt;
            text-transform: uppercase;
            margin-bottom: 5px;
        }}
        
        .info-value {{
            color: #e2e8f0;
            font-size: 11pt;
            font-weight: 600;
        }}
        
        .chart-container {{
            text-align: center;
            margin: 20px 0;
        }}
        
        .chart-container img {{
            max-width: 100%;
            height: auto;
            border-radius: 8px;
        }}
        
        .text-block {{
            background: #161b22;
            padding: 15px;
            border-radius: 6px;
            border-left: 3px solid #58a6ff;
            margin: 10px 0;
        }}
        
        .text-block p {{
            margin: 0;
        }}
        
        .footer {{
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #30363d;
            font-size: 9pt;
            color: #6b7280;
            text-align: center;
        }}
        
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
        }}
        
        th, td {{
            padding: 10px;
            text-align: left;
            border-bottom: 1px solid #30363d;
        }}
        
        th {{
            background: #161b22;
            color: #58a6ff;
            font-weight: 600;
        }}
        
        .tag {{
            display: inline-block;
            background: #21262d;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 9pt;
            margin: 2px;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🚨 Nanobot SOC - Incident Report</h1>
        <div class="subtitle">Report Investigazione Autonoma Generato il {datetime.now().strftime("%d/%m/%Y %H:%M")}</div>
    </div>
    
    <div class="classification-badge badge-{incident.get('classification', 'UNKNOWN')}">
        {incident.get('classification', 'UNKNOWN')}
    </div>
    
    <div class="score-hero">
        <div class="score-value">{incident.get('score', 0)}</div>
        <div class="score-label">PUNTEGGIO TOTALE</div>
    </div>
    
    <div class="section">
        <h2>📋 Informazioni Incidente</h2>
        <div class="info-grid">
            <div class="info-item">
                <div class="info-label">ID Incidente</div>
                <div class="info-value">{incident.get('id', 'N/A')}</div>
            </div>
            <div class="info-item">
                <div class="info-label">Target</div>
                <div class="info-value">{incident.get('target', 'N/A')}</div>
            </div>
            <div class="info-item">
                <div class="info-label">Severity</div>
                <div class="info-value">{incident.get('severity', 'N/A').upper()}</div>
            </div>
            <div class="info-item">
                <div class="info-label">Data Creazione</div>
                <div class="info-value">{incident.get('created', 'N/A')}</div>
            </div>
            <div class="info-item">
                <div class="info-label">Report Correlati</div>
                <div class="info-value">{incident.get('report_count', 0)}</div>
            </div>
            <div class="info-item">
                <div class="info-label">Classificazione</div>
                <div class="info-value">{incident.get('classification', 'N/A')}</div>
            </div>
        </div>
    </div>
    
    <div class="section">
        <h2>📊 Breakdown Score</h2>
        {'<div class="chart-container"><img src="data:image/png;base64,' + breakdown_chart + '" alt="Breakdown Chart"></div>' if breakdown_chart else '<p>Grafico non disponibile</p>'}
    </div>
    
    <div class="section">
        <h2>📝 Summary</h2>
        <div class="text-block">
            <p>{incident.get('summary', 'Nessun summary disponibile')}</p>
        </div>
    </div>
    
    <div class="section">
        <h2>🔍 Root Cause</h2>
        <div class="text-block">
            <p>{incident.get('root_cause', 'Root cause non identificata')}</p>
        </div>
    </div>
    
    <div class="section">
        <h2>🛠️ Remediation Suggerita</h2>
        <div class="text-block">
            <p>{incident.get('remediation', 'Nessuna remediation disponibile')}</p>
        </div>
    </div>
    
    <div class="section">
        <h2>🎯 Asset Coinvolti</h2>
        <div>
            {''.join(['<span class="tag">' + asset + '</span>' for asset in incident.get('assets', [])])}
        </div>
    </div>
    
    <div class="section">
        <h2>🚨 Alert Correlati</h2>
        <table>
            <thead>
                <tr>
                    <th>Alert</th>
                </tr>
            </thead>
            <tbody>
                {''.join(['<tr><td>' + alert + '</td></tr>' for alert in incident.get('alerts', [])])}
            </tbody>
        </table>
    </div>
    
    <div class="section">
        <h2>🔍 Investigazioni</h2>
        <table>
            <thead>
                <tr>
                    <th>Investigazione</th>
                </tr>
            </thead>
            <tbody>
                {''.join(['<tr><td>' + inv + '</td></tr>' for inv in incident.get('investigations', [])])}
            </tbody>
        </table>
    </div>
    
    {'<div class="section"><h2>📅 Timeline</h2><div class="chart-container"><img src="data:image/png;base64,' + timeline_chart + '" alt="Timeline"></div></div>' if timeline_chart else ''}
    
    <div class="footer">
        <p><strong>Nanobot SOC</strong> - Sistema di Investigazione Autonoma</p>
        <p>Report generato automaticamente - {datetime.now().strftime("%d/%m/%Y %H:%M:%S")}</p>
        <p>Confidenziale - Uso Interno</p>
    </div>
</body>
</html>
"""
        
        # Genera PDF
        pdf_bytes = HTML(string=html_content).write_pdf()
        
        logger.info(f"[PDF Generator] Report PDF generato: {len(pdf_bytes)} bytes")
        return pdf_bytes
        
    except Exception as e:
        logger.error(f"[PDF Generator] Errore generazione PDF: {e}", exc_info=True)
        return None


def save_pdf_report(incident: Dict, filepath: str) -> bool:
    """
    Genera e salva report PDF su filesystem.
    
    Args:
        incident: Dati incidente
        filepath: Path dove salvare il PDF
        
    Returns:
        True se successo, False altrimenti
    """
    pdf_bytes = generate_pdf_report(incident)
    
    if pdf_bytes is None:
        return False
    
    try:
        with open(filepath, 'wb') as f:
            f.write(pdf_bytes)
        logger.info(f"[PDF Generator] PDF salvato: {filepath}")
        return True
    except Exception as e:
        logger.error(f"[PDF Generator] Errore salvataggio PDF: {e}")
        return False
