"""
Threat Actor PDF Report Generator - Fase 6d
Genera PDF professionali per threat actors con tutte le informazioni raccolte.

Include:
- Summary e statistiche
- Timeline eventi
- Infrastrutture
- Campagne correlate
- Feed TI hits
- Reputation e classification
- Story narrative
"""
import os
import sqlite3
import json
import logging
from datetime import datetime
from typing import Dict, Optional
from pathlib import Path

logger = logging.getLogger(__name__)

DB_PATH = "/opt/nanobot/data/threat_tracking.db"
REPORTS_DIR = "/opt/nanobot/data/reports"
TEMPLATES_DIR = "/opt/nanobot/modules/threat_tracking/templates"

# Crea directory reports se non esiste
Path(REPORTS_DIR).mkdir(parents=True, exist_ok=True)
Path(TEMPLATES_DIR).mkdir(parents=True, exist_ok=True)


def generate_pdf_report(actor_id: str, language: str = "IT", output_path: str = None) -> Dict:
    """
    Genera PDF report completo per un threat actor.
    
    Args:
        actor_id: ID dell'attore
        language: lingua (IT o EN)
        output_path: percorso file output (opzionale)
    
    Returns:
        Dict con path del PDF e metadati
    """
    try:
        # Genera tutti i dati necessari
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # Dati base attore
        cur.execute("SELECT * FROM threat_actors WHERE actor_id = ?", (actor_id,))
        actor = cur.fetchone()
        
        if not actor:
            conn.close()
            return {"error": "Actor not found"}
        
        # Timeline
        from .actor_timeline import generate_timeline
        timeline = generate_timeline(actor_id, limit=500)
        
        # Story
        from .story_generator import generate_story
        story_data = generate_story(actor_id, language=language)
        
        # Reputation
        from .reputation_scorer import calculate_reputation_score
        reputation = calculate_reputation_score(actor_id)
        
        # Classification
        from .actor_classifier import classify_actor
        classification = classify_actor(actor_id)
        
        # Infrastrutture
        cur.execute("""
            SELECT DISTINCT source_ip, source_asn, source_country, source_provider
            FROM attack_sessions
            WHERE actor_id = ?
            ORDER BY source_ip
        """, (actor_id,))
        infrastructures = [dict(row) for row in cur.fetchall()]
        
        # Campagne correlate
        try:
            cur.execute("""
                SELECT c.campaign_id, c.name, c.cluster_type, c.risk_score
                FROM campaigns c
                INNER JOIN campaign_actor_links cal ON c.campaign_id = cal.campaign_id
                WHERE cal.actor_id = ?
            """, (actor_id,))
            campaigns = [dict(row) for row in cur.fetchall()]
        except sqlite3.OperationalError:
            cur.execute("""
                SELECT campaign_id, name, cluster_type, risk_score
                FROM campaigns
                WHERE actor_ids LIKE ?
            """, (f'%{actor_id}%',))
            campaigns = [dict(row) for row in cur.fetchall()]
        
        conn.close()
        
        # Genera nome file se non specificato
        if not output_path:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"{REPORTS_DIR}/threat_actor_{actor_id}_{timestamp}.pdf"
        
        # Genera HTML dal template
        html_content = _generate_html_report(
            actor=dict(actor),
            timeline=timeline,
            story=story_data.get('story', ''),
            reputation=reputation,
            classification=classification,
            infrastructures=infrastructures,
            campaigns=campaigns,
            language=language
        )
        
        # Converti HTML in PDF
        _html_to_pdf(html_content, output_path)
        
        logger.info(f"[PDF Report] Generated for {actor_id}: {output_path}")
        
        return {
            "actor_id": actor_id,
            "pdf_path": output_path,
            "file_size": os.path.getsize(output_path),
            "generated_at": datetime.now().isoformat(),
            "metadata": {
                "total_events": timeline.get('stats', {}).get('total_events', 0),
                "reputation_score": reputation.get('score', 0),
                "classification": classification.get('classification', 'UNKNOWN'),
                "campaigns_count": len(campaigns),
                "infrastructures_count": len(infrastructures)
            }
        }
        
    except Exception as e:
        logger.error(f"[PDF Report] Error generating report for {actor_id}: {e}", exc_info=True)
        return {"error": str(e)}


def _generate_html_report(actor: Dict, timeline: Dict, story: str, 
                          reputation: Dict, classification: Dict,
                          infrastructures: list, campaigns: list,
                          language: str = "IT") -> str:
    """Genera HTML per il report PDF"""
    
    # Template HTML con CSS inline per PDF
    html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Threat Actor Report - {actor['actor_id']}</title>
    <style>
        body {{
            font-family: 'Arial', sans-serif;
            font-size: 11px;
            line-height: 1.4;
            color: #333;
            margin: 20px;
        }}
        
        .header {{
            border-bottom: 3px solid #0066cc;
            padding-bottom: 10px;
            margin-bottom: 20px;
        }}
        
        .header h1 {{
            color: #0066cc;
            margin: 0;
            font-size: 24px;
        }}
        
        .header .subtitle {{
            color: #666;
            font-size: 12px;
            margin-top: 5px;
        }}
        
        .section {{
            margin-bottom: 25px;
            page-break-inside: avoid;
        }}
        
        .section h2 {{
            color: #0066cc;
            border-bottom: 2px solid #0066cc;
            padding-bottom: 5px;
            font-size: 16px;
            margin-bottom: 10px;
        }}
        
        .section h3 {{
            color: #333;
            font-size: 13px;
            margin-top: 15px;
            margin-bottom: 8px;
        }}
        
        .summary-box {{
            background: #f0f8ff;
            border-left: 4px solid #0066cc;
            padding: 15px;
            margin-bottom: 20px;
        }}
        
        .summary-box h3 {{
            margin-top: 0;
            color: #0066cc;
        }}
        
        .stats-grid {{
            display: table;
            width: 100%;
            margin-bottom: 15px;
        }}
        
        .stats-row {{
            display: table-row;
        }}
        
        .stats-cell {{
            display: table-cell;
            padding: 8px;
            border: 1px solid #ddd;
        }}
        
        .stats-label {{
            font-weight: bold;
            color: #666;
            width: 40%;
        }}
        
        .stats-value {{
            color: #333;
        }}
        
        .high-risk {{
            color: #d9534f;
            font-weight: bold;
        }}
        
        .medium-risk {{
            color: #f0ad4e;
            font-weight: bold;
        }}
        
        .low-risk {{
            color: #5cb85c;
            font-weight: bold;
        }}
        
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 15px;
            font-size: 10px;
        }}
        
        table th {{
            background: #0066cc;
            color: white;
            padding: 8px;
            text-align: left;
            font-weight: bold;
        }}
        
        table td {{
            padding: 6px;
            border-bottom: 1px solid #ddd;
        }}
        
        table tr:nth-child(even) {{
            background: #f9f9f9;
        }}
        
        .timeline-event {{
            margin-bottom: 10px;
            padding: 8px;
            border-left: 3px solid #0066cc;
            background: #f9f9f9;
        }}
        
        .timeline-event .timestamp {{
            font-weight: bold;
            color: #0066cc;
        }}
        
        .timeline-event .severity {{
            font-weight: bold;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 9px;
        }}
        
        .severity-CRITICAL {{
            background: #d9534f;
            color: white;
        }}
        
        .severity-HIGH {{
            background: #f0ad4e;
            color: white;
        }}
        
        .severity-MEDIUM {{
            background: #5bc0de;
            color: white;
        }}
        
        .severity-LOW {{
            background: #5cb85c;
            color: white;
        }}
        
        .footer {{
            margin-top: 30px;
            padding-top: 10px;
            border-top: 1px solid #ddd;
            font-size: 9px;
            color: #999;
            text-align: center;
        }}
        
        .story-section {{
            background: #fafafa;
            padding: 15px;
            border: 1px solid #ddd;
            margin-bottom: 15px;
        }}
        
        .reputation-score {{
            font-size: 32px;
            font-weight: bold;
            color: #0066cc;
            text-align: center;
            margin: 10px 0;
        }}
        
        .page-break {{
            page-break-after: always;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Threat Intelligence Report</h1>
        <div class="subtitle">
            Actor ID: {actor['actor_id']} | 
            Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | 
            Language: {language}
        </div>
    </div>
    
    <div class="summary-box">
        <h3>Executive Summary</h3>
        <div class="stats-grid">
            <div class="stats-row">
                <div class="stats-cell stats-label">Threat Actor ID:</div>
                <div class="stats-cell stats-value">{actor['actor_id']}</div>
            </div>
            <div class="stats-row">
                <div class="stats-cell stats-label">First Seen:</div>
                <div class="stats-cell stats-value">{actor['first_seen']}</div>
            </div>
            <div class="stats-row">
                <div class="stats-cell stats-label">Last Seen:</div>
                <div class="stats-cell stats-value">{actor['last_seen']}</div>
            </div>
            <div class="stats-row">
                <div class="stats-cell stats-label">Total Sessions:</div>
                <div class="stats-cell stats-value">{actor['total_sessions']}</div>
            </div>
            <div class="stats-row">
                <div class="stats-cell stats-label">Reputation Score:</div>
                <div class="stats-cell stats-value {('high-risk' if reputation.get('score', 0) >= 70 else 'medium-risk' if reputation.get('score', 0) >= 40 else 'low-risk')}">
                    {reputation.get('score', 0):.1f}/100
                </div>
            </div>
            <div class="stats-row">
                <div class="stats-cell stats-label">Classification:</div>
                <div class="stats-cell stats-value">{classification.get('classification', 'UNKNOWN')}</div>
            </div>
        </div>
    </div>
    
    <div class="section">
        <h2>Reputation Analysis</h2>
        <div class="reputation-score">{reputation.get('score', 0):.1f}</div>
        <p style="text-align: center; color: #666;">out of 100</p>
        
        <h3>Breakdown</h3>
        <table>
            <thead>
                <tr>
                    <th>Factor</th>
                    <th>Score</th>
                    <th>Weight</th>
                    <th>Contribution</th>
                    <th>Details</th>
                </tr>
            </thead>
            <tbody>
"""
    
    # Aggiungi breakdown reputation
    if 'breakdown' in reputation:
        for factor, data in sorted(reputation['breakdown'].items(), 
                                   key=lambda x: x[1].get('weighted', 0), 
                                   reverse=True):
            html += f"""
                <tr>
                    <td><strong>{factor.replace('_', ' ').title()}</strong></td>
                    <td>{data.get('score', 0):.1f}</td>
                    <td>{data.get('weight', 0)*100:.0f}%</td>
                    <td>{data.get('weighted', 0):.1f}</td>
                    <td>{data.get('details', '')}</td>
                </tr>
"""
    
    html += """
            </tbody>
        </table>
    </div>
    
    <div class="page-break"></div>
"""
    
    # Timeline
    if timeline and 'events' in timeline:
        events = timeline['events'][:20]  # Limita a 20 eventi nel PDF
        if events:
            html += f"""
    <div class="section">
        <h2>Activity Timeline (Last {len(events)} Events)</h2>
"""
            
            for event in events:
                severity = event.get('severity', 'UNKNOWN')
                details = event.get('details', {})
                
                html += f"""
        <div class="timeline-event">
            <span class="timestamp">{event['timestamp']}</span>
            <span class="severity severity-{severity}">{severity}</span>
            <strong>{event['type']}</strong><br>
            <small>
                IP: {details.get('source_ip', 'N/A')} | 
                ASN: {details.get('source_asn', 'N/A')} | 
                Country: {details.get('source_country', 'N/A')}
            </small>
        </div>
"""
            
            html += """
    </div>
"""
    
    # Infrastrutture
    if infrastructures:
        html += f"""
    <div class="section">
        <h2>Infrastructure ({len(infrastructures)} Unique IPs)</h2>
        <table>
            <thead>
                <tr>
                    <th>IP Address</th>
                    <th>ASN</th>
                    <th>Country</th>
                    <th>Provider</th>
                </tr>
            </thead>
            <tbody>
"""
        
        for infra in infrastructures[:30]:  # Limita a 30 righe
            html += f"""
                <tr>
                    <td><code>{infra.get('source_ip', 'N/A')}</code></td>
                    <td>{infra.get('source_asn', 'N/A')}</td>
                    <td>{infra.get('source_country', 'N/A')}</td>
                    <td>{infra.get('source_provider', 'N/A')}</td>
                </tr>
"""
        
        html += """
            </tbody>
        </table>
    </div>
"""
    
    # Campagne
    if campaigns:
        html += f"""
    <div class="page-break"></div>
    <div class="section">
        <h2>Correlated Campaigns ({len(campaigns)})</h2>
        <table>
            <thead>
                <tr>
                    <th>Campaign ID</th>
                    <th>Name</th>
                    <th>Type</th>
                    <th>Risk Score</th>
                </tr>
            </thead>
            <tbody>
"""
        
        for campaign in campaigns[:20]:
            risk_class = 'high-risk' if campaign.get('risk_score', 0) >= 70 else 'medium-risk' if campaign.get('risk_score', 0) >= 40 else 'low-risk'
            html += f"""
                <tr>
                    <td><code>{campaign.get('campaign_id', 'N/A')[:30]}...</code></td>
                    <td>{campaign.get('name', 'N/A')}</td>
                    <td>{campaign.get('cluster_type', 'N/A')}</td>
                    <td class="{risk_class}">{campaign.get('risk_score', 0):.1f}</td>
                </tr>
"""
        
        html += """
            </tbody>
        </table>
    </div>
"""
    
    # Story/Narrative
    if story:
        html += f"""
    <div class="page-break"></div>
    <div class="section">
        <h2>Threat Narrative</h2>
        <div class="story-section">
            {story.replace('\\n', '<br>')}
        </div>
    </div>
"""
    
    # Footer
    html += f"""
    <div class="footer">
        <p>Generated by Nanobot Threat Intelligence Platform | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>This report is confidential and intended for authorized personnel only.</p>
    </div>
</body>
</html>
"""
    
    return html


def _html_to_pdf(html_content: str, output_path: str):
    """Converte HTML in PDF usando pdfkit/wkhtmltopdf"""
    try:
        import pdfkit
        
        # Opzioni wkhtmltopdf
        options = {
            'page-size': 'A4',
            'margin-top': '15mm',
            'margin-right': '15mm',
            'margin-bottom': '15mm',
            'margin-left': '15mm',
            'encoding': "UTF-8",
            'outline': None,
            'enable-local-file-access': None,
            'quiet': ''
        }
        
        pdfkit.from_string(html_content, output_path, options=options)
        
        logger.info(f"[PDF Report] PDF generated: {output_path}")
        
    except Exception as e:
        logger.error(f"[PDF Report] Error converting HTML to PDF: {e}")
        raise


def list_reports(actor_id: str = None, limit: int = 20) -> list:
    """
    Lista PDF reports disponibili.
    
    Args:
        actor_id: filtra per attore (opzionale)
        limit: numero massimo di reports
    
    Returns:
        Lista di reports
    """
    try:
        reports = []
        
        if not os.path.exists(REPORTS_DIR):
            return reports
        
        for filename in os.listdir(REPORTS_DIR):
            if filename.endswith('.pdf'):
                if actor_id and actor_id not in filename:
                    continue
                
                filepath = os.path.join(REPORTS_DIR, filename)
                stat = os.stat(filepath)
                
                reports.append({
                    "filename": filename,
                    "path": filepath,
                    "size": stat.st_size,
                    "created_at": datetime.fromtimestamp(stat.st_ctime).isoformat(),
                    "modified_at": datetime.fromtimestamp(stat.st_mtime).isoformat()
                })
        
        # Ordina per data (più recente prima)
        reports.sort(key=lambda x: x['modified_at'], reverse=True)
        
        return reports[:limit]
        
    except Exception as e:
        logger.error(f"[PDF Report] Error listing reports: {e}")
        return []


def delete_report(filename: str) -> bool:
    """
    Elimina un report PDF.
    
    Args:
        filename: nome del file
    
    Returns:
        True se successo, False altrimenti
    """
    try:
        filepath = os.path.join(REPORTS_DIR, filename)
        
        if os.path.exists(filepath):
            os.remove(filepath)
            logger.info(f"[PDF Report] Deleted: {filename}")
            return True
        
        return False
        
    except Exception as e:
        logger.error(f"[PDF Report] Error deleting {filename}: {e}")
        return False
