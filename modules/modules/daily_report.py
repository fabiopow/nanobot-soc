"""
Daily Report Generator - Fase 5.5 (Fix API Keys)
"""
import json
import os
from datetime import datetime, timedelta
from collections import Counter

DATA_DIR = "/opt/nanobot/data"

def safe_load_json(filepath, default=None):
    """Carica un file JSON in modo sicuro"""
    try:
        if os.path.exists(filepath):
            with open(filepath, 'r', encoding='utf-8') as f:
                return json.load(f)
    except Exception as e:
        print(f"[DAILY_REPORT] Errore caricamento {filepath}: {e}")
    return default if default is not None else {}

def get_banned_ips_24h():
    """Conta IP bannati nelle ultime 24h"""
    ban_file = os.path.join(DATA_DIR, "banned_ips.json")
    bans = safe_load_json(ban_file, [])
    
    if not isinstance(bans, list):
        return 0, 0
    
    cutoff = datetime.now() - timedelta(hours=24)
    recent_bans = []
    
    for ban in bans:
        try:
            ts = ban.get("timestamp") or ban.get("banned_at") or ban.get("ts")
            if not ts:
                continue
            ban_time = datetime.fromisoformat(ts.replace('Z', '+00:00'))
            if ban_time.replace(tzinfo=None) >= cutoff:
                recent_bans.append(ban)
        except:
            continue
    
    total_bans = len(bans)
    return len(recent_bans), total_bans

def get_playbook_stats_24h():
    """Statistiche playbook ultime 24h"""
    log_file = os.path.join(DATA_DIR, "playbook_executions.jsonl")
    
    if not os.path.exists(log_file):
        return {"total": 0, "real": 0, "simulated": 0, "top_playbooks": []}
    
    cutoff = datetime.now() - timedelta(hours=24)
    executions = []
    
    try:
        with open(log_file, 'r', encoding='utf-8') as f:
            for line in f:
                if line.strip():
                    try:
                        record = json.loads(line)
                        exec_time = datetime.fromisoformat(record.get("timestamp", ""))
                        if exec_time >= cutoff:
                            executions.append(record)
                    except:
                        continue
    except Exception as e:
        print(f"[DAILY_REPORT] Errore lettura playbook log: {e}")
        return {"total": 0, "real": 0, "simulated": 0, "top_playbooks": []}
    
    total = len(executions)
    real = sum(1 for e in executions if not e.get("simulated", False))
    simulated = total - real
    
    playbook_counts = Counter(e.get("playbook_name", "Unknown") for e in executions)
    top_playbooks = playbook_counts.most_common(3)
    
    return {
        "total": total,
        "real": real,
        "simulated": simulated,
        "top_playbooks": top_playbooks
    }

def get_top_risky_ips(limit=5):
    """Top IP per risk score"""
    risk_data = safe_load_json(os.path.join(DATA_DIR, "persona_risk.json"), {})
    
    ip_scores = []
    for ip, entries in risk_data.items():
        if isinstance(entries, list) and len(entries) > 0:
            latest = entries[-1]
            score = latest.get("risk_score", 0)
            level = latest.get("risk_level", "UNKNOWN")
            ip_scores.append({"ip": ip, "score": score, "level": level})
    
    ip_scores.sort(key=lambda x: x["score"], reverse=True)
    return ip_scores[:limit]

def get_high_risk_hosts(limit=5):
    """Lista IP ad alto rischio (HIGH o CRITICAL)"""
    risk_data = safe_load_json(os.path.join(DATA_DIR, "persona_risk.json"), {})
    
    high_risk = []
    for ip, entries in risk_data.items():
        if isinstance(entries, list) and len(entries) > 0:
            latest = entries[-1]
            level = latest.get("risk_level", "")
            if level in ["HIGH", "CRITICAL"]:
                score = latest.get("risk_score", 0)
                high_risk.append({"ip": ip, "score": score, "level": level})
    
    high_risk.sort(key=lambda x: x["score"], reverse=True)
    return high_risk[:limit]

def get_api_status():
    """Stato delle API - legge direttamente da api_keys.json"""
    try:
        api_keys_file = "/opt/nanobot/config/api_keys.json"
        with open(api_keys_file, 'r') as f:
            keys = json.load(f)
        
        apis = {
            "AbuseIPDB": keys.get("abuseipdb"),
            "GreyNoise": keys.get("greynoise"),
            "VirusTotal": keys.get("virustotal"),
            "OTX": keys.get("otx")
        }
        
        status = {}
        for name, key in apis.items():
            if key and len(str(key)) > 10:
                status[name] = "✅"
            elif key:
                status[name] = "⚠️"
            else:
                status[name] = "❌"
        
        return status
    except Exception as e:
        print(f"[DAILY_REPORT] Errore API status: {e}")
        return {}

def get_persona_summary():
    """Riepilogo Persona UBA"""
    risk_data = safe_load_json(os.path.join(DATA_DIR, "persona_risk.json"), {})
    drift_data = safe_load_json(os.path.join(DATA_DIR, "persona_drift.json"), {})
    
    total_hosts = len(risk_data)
    high_risk_hosts = 0
    
    for ip, entries in risk_data.items():
        if isinstance(entries, list) and len(entries) > 0:
            latest = entries[-1]
            if latest.get("risk_level") in ["HIGH", "CRITICAL"]:
                high_risk_hosts += 1
    
    drift_values = []
    for ip, entries in drift_data.items():
        if isinstance(entries, list) and len(entries) > 0:
            latest = entries[-1]
            d = latest.get("drift_score") or latest.get("drift") or 0
            if isinstance(d, (int, float)):
                drift_values.append(d)
    
    avg_drift = sum(drift_values) / len(drift_values) if drift_values else 0
    
    return {
        "total_hosts": total_hosts,
        "high_risk_hosts": high_risk_hosts,
        "avg_drift": round(avg_drift, 1)
    }

def get_top_attackers_24h(limit=5):
    """Top IP per numero di alert nelle ultime 24h"""
    try:
        from modules import threat_logger
        events = threat_logger.get_recent_threats(limit=10000)
        cutoff = datetime.now() - timedelta(hours=24)
        
        ip_counter = Counter()
        for e in events:
            try:
                ts = datetime.fromisoformat(e.get('timestamp', ''))
                if ts >= cutoff:
                    ip = e.get('ip')
                    if ip:
                        ip_counter[ip] += 1
            except:
                continue
        
        return ip_counter.most_common(limit)
    except Exception as e:
        print(f"[DAILY_REPORT] Errore top attackers: {e}")
        return []



def generate_html_report():
    """Genera report HTML moderno con design a card"""
    now = datetime.now()
    date_str = now.strftime("%d/%m/%Y %H:%M")

    recent_bans, total_bans = get_banned_ips_24h()
    playbook_stats = get_playbook_stats_24h()
    high_risk_hosts = get_high_risk_hosts(5)
    api_status = get_api_status()
    persona_summary = get_persona_summary()
    top_attackers = get_top_attackers_24h(5)
    es_summary = get_es_alerts_summary_24h(5)
    timeline_summary = get_timeline_summary_7d()
    geo_summary = get_geo_summary_24h(5)
    soar_summary = get_soar_summary_24h()

    css = """
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { background: radial-gradient(ellipse at top, #0a1929 0%, #0d1117 60%); color: #e6edf3;
           font-family: 'Segoe UI', 'JetBrains Mono', monospace; padding: 30px; }
    .wrap { max-width: 1000px; margin: 0 auto; }
    .hero { text-align: center; padding: 30px 0; }
    .hero h1 { font-size: 2.4rem; letter-spacing: 3px;
        background: linear-gradient(135deg, #fff 0%, #00d4ff 50%, #7b61ff 100%);
        -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
    .hero .date { color: #8b949e; margin-top: 8px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin: 24px 0; }
    .card { background: rgba(22,27,34,0.85); border: 1px solid rgba(255,255,255,0.08); border-radius: 14px;
        padding: 20px; text-align: center; position: relative; overflow: hidden; }
    .card::before { content: ''; position: absolute; top: 0; left: 0; right: 0; height: 3px; background: var(--acc); }
    .c1{--acc:#00d4ff}.c2{--acc:#58a6ff}.c3{--acc:#ff6b6b}.c4{--acc:#51cf66}.c5{--acc:#7b61ff}.c6{--acc:#f59e0b}
    .card .lbl { color: #8b949e; font-size: 0.7em; text-transform: uppercase; letter-spacing: 2px; margin-bottom: 10px; }
    .card .val { font-size: 2rem; font-weight: 800; color: var(--acc); }
    .card .sub { color: #8b949e; font-size: 0.8em; margin-top: 6px; }
    .section { background: rgba(22,27,34,0.85); border: 1px solid rgba(255,255,255,0.08); border-radius: 14px;
        padding: 24px; margin-bottom: 20px; }
    .section h2 { color: #00d4ff; font-size: 1.1rem; margin-bottom: 16px; letter-spacing: 1px;
        border-bottom: 1px solid rgba(0,212,255,0.2); padding-bottom: 10px; }
    .row { display: flex; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid rgba(255,255,255,0.05); font-size: 0.9em; }
    .row:last-child { border-bottom: none; }
    .row .k { color: #8b949e; }
    .row .v { color: #e6edf3; font-weight: 600; }
    .badge { display: inline-block; padding: 2px 10px; border-radius: 100px; font-size: 0.75em; font-weight: 700; }
    .b-red { background: rgba(255,107,107,0.15); color: #ff6b6b; }
    .b-orange { background: rgba(245,158,11,0.15); color: #f59e0b; }
    .b-green { background: rgba(81,207,102,0.15); color: #51cf66; }
    .footer { text-align: center; color: #8b949e; font-size: 0.8em; margin-top: 30px; }
    """

    # Card metriche
    cards = f"""
    <div class="grid">
        <div class="card c1"><div class="lbl">Alerts Suricata 24h</div><div class="val">{es_summary['total']:,}</div><div class="sub">eventi rilevati</div></div>
        <div class="card c2"><div class="lbl">Eventi 7gg</div><div class="val">{timeline_summary['total']:,}</div><div class="sub">picco {timeline_summary['max_count']}</div></div>
        <div class="card c3"><div class="lbl">Ban Totali</div><div class="val">{total_bans}</div><div class="sub">{recent_bans} ultime 24h</div></div>
        <div class="card c4"><div class="lbl">Host Tracciati</div><div class="val">{persona_summary['total_hosts']}</div><div class="sub">drift {persona_summary['avg_drift']}</div></div>
        <div class="card c5"><div class="lbl">Playbook 24h</div><div class="val">{playbook_stats['total']}</div><div class="sub">{playbook_stats['real']} reali</div></div>
        <div class="card c6"><div class="lbl">Host Alto Rischio</div><div class="val">{len(high_risk_hosts)}</div><div class="sub">HIGH/CRITICAL</div></div>
    </div>
    """

    # Sezione host alto rischio
    risk_rows = ""
    for host in high_risk_hosts:
        cls = "b-red" if host['level'] == "CRITICAL" else "b-orange"
        risk_rows += f'<div class="row"><span class="k">{host["ip"]}</span><span class="v"><span class="badge {cls}">{host["level"]}</span> {host["score"]}</span></div>'
    if not risk_rows:
        risk_rows = '<div class="row"><span class="k">Nessun host ad alto rischio</span></div>'

    # Sezione top attackers
    atk_rows = ""
    for ip, count in top_attackers[:5]:
        atk_rows += f'<div class="row"><span class="k">{ip}</span><span class="v">{count:,} alert</span></div>'
    if not atk_rows:
        atk_rows = '<div class="row"><span class="k">Nessun attacco rilevato</span></div>'

    # Sezione signature
    sig_rows = ""
    for sig, count in es_summary['signatures'][:5]:
        sig_rows += f'<div class="row"><span class="k">{sig[:60]}</span><span class="v">{count:,}</span></div>'
    if not sig_rows:
        sig_rows = '<div class="row"><span class="k">Nessuna signature</span></div>'

    # Sezione API
    api_rows = ""
    for name, status in api_status.items():
        api_rows += f'<div class="row"><span class="k">{name}</span><span class="v">{status}</span></div>'

    # Sezione Geo
    geo_rows = ""
    if geo_summary:
        for country, count in geo_summary[:5]:
            geo_rows += f'<div class="row"><span class="k">{country}</span><span class="v">{count:,} attacchi</span></div>'
    else:
        geo_rows = '<div class="row"><span class="k">Nessun dato geo disponibile</span></div>'
    
    # Cluster section (se disponibili - placeholder per FASE 21)
    cluster_rows = '<div class="row"><span class="k">Nessun cluster rilevato</span></div>'
    
    html = f"""<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Nanobot Daily Report - {date_str}</title>
<style>{css}</style>
</head>
<body>
<div class="wrap">
    <div class="hero">
        <h1>🛡️ NANOBOT SOAR</h1>
        <div class="date">Daily Report — {date_str}</div>
    </div>
    {cards}
    <div class="section"><h2>⚠️ Host ad Alto Rischio</h2>{risk_rows}</div>
    <div class="section"><h2>🔥 Top Attackers (24h)</h2>{atk_rows}</div>
    <div class="section"><h2>🎯 Top Signature Suricata</h2>{sig_rows}</div>
    <div class="section"><h2>🌍 Top Paesi</h2>{geo_rows}</div>
    <div class="section"><h2>🧬 Cluster Detection</h2>{cluster_rows}</div>
    <div class="section"><h2>🔑 Threat Intelligence API</h2>{api_rows}</div>
    <div class="footer">Generato automaticamente da Nanobot SOAR — {date_str}</div>
</div>
</body>
</html>"""
    return html



def extract_report_metadata(filepath):
    """Estrae metriche chiave da un report HTML salvato (senza parsing pesante)"""
    import re
    import os
    
    try:
        if not os.path.exists(filepath):
            return {}
        
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        
        meta = {}
        
        # Determina se è report moderno (ha metric cards) o legacy (ha <pre>)
        meta['is_modern'] = 'class="card c1"' in content or 'metric cards' in content.lower()
        
        # Estrai metriche principali usando regex semplici
        # Alerts Suricata
        m = re.search(r'Alerts Suricata.*?<div class="val">(\d[\d,]*)</div>', content, re.DOTALL)
        if m:
            meta['alerts'] = m.group(1).replace(',', '')
        else:
            # Legacy: cerca nel <pre>
            m = re.search(r'Suricata Alerts.*?Totale: \*(\d[\d,]*)\*', content, re.DOTALL)
            if m:
                meta['alerts'] = m.group(1).replace(',', '')
        
        # Timeline 7gg
        m = re.search(r'Eventi 7gg.*?<div class="val">(\d[\d,]*)</div>', content, re.DOTALL)
        if m:
            meta['timeline'] = m.group(1).replace(',', '')
        else:
            m = re.search(r'Timeline \(7gg\).*?Totale: \*(\d[\d,]*)\*', content, re.DOTALL)
            if m:
                meta['timeline'] = m.group(1).replace(',', '')
        
        # Ban totali
        m = re.search(r'Ban Totali.*?<div class="val">(\d+)</div>', content, re.DOTALL)
        if m:
            meta['bans'] = m.group(1)
        else:
            m = re.search(r'Ban Summary.*?Storico: \*(\d+)\*', content, re.DOTALL)
            if m:
                meta['bans'] = m.group(1)
        
        # Host tracciati
        m = re.search(r'Host Tracciati.*?<div class="val">(\d+)</div>', content, re.DOTALL)
        if m:
            meta['hosts'] = m.group(1)
        else:
            m = re.search(r'Host tracciati: \*(\d+)\*', content, re.DOTALL)
            if m:
                meta['hosts'] = m.group(1)
        
        # Host alto rischio
        m = re.search(r'Host Alto Rischio.*?<div class="val">(\d+)</div>', content, re.DOTALL)
        if m:
            meta['high_risk'] = m.group(1)
        else:
            m = re.search(r'<span class="badge b-red">CRITICAL</span>', content)
            criticals = len(re.findall(r'<span class="badge b-red">CRITICAL</span>', content))
            highs = len(re.findall(r'<span class="badge b-orange">HIGH</span>', content))
            if criticals + highs > 0:
                meta['high_risk'] = str(criticals + highs)
            else:
                # Legacy: conta righe con 🔴 o 🟠
                criticals = content.count('🔴')
                highs = content.count('🟠')
                if criticals + highs > 0:
                    meta['high_risk'] = str(criticals + highs)
        
        meta['size'] = os.path.getsize(filepath)
        
        # Severity breakdown (conta badge colorati)
        meta['severity_critical'] = len(re.findall(r'class="badge b-red"', content))
        meta['severity_high'] = len(re.findall(r'class="badge b-orange"', content))
        meta['severity_medium'] = len(re.findall(r'class="badge b-yellow"', content))
        meta['severity_low'] = len(re.findall(r'class="badge b-green"', content))
        
        # Cluster (se presente)
        m = re.search(r'Cluster.*?<div class="val">(\d+)</div>', content, re.DOTALL)
        if m:
            meta['clusters'] = m.group(1)
        else:
            m = re.search(r'Cluster \(.*?\): \*(\d+)\*', content, re.DOTALL)
            if m:
                meta['clusters'] = m.group(1)
        
        # Geo (paesi rilevati)
        m = re.search(r'Top Paesi.*?(\d+)(?:\s*paesi)?', content, re.DOTALL)
        if m:
            meta['countries'] = m.group(1)
        else:
            # Conta righe nella sezione geo
            geo_section = re.search(r'Top Paesi.*?(?=<div class="section"|<div class="footer")', content, re.DOTALL)
            if geo_section:
                meta['countries'] = str(len(re.findall(r'class="k"', geo_section.group(0))))
        
        return meta
        
    except Exception as e:
        return {}


def generate_pdf_report(output_path=None):
    """Genera report PDF professionale dall'HTML moderno
    
    Args:
        output_path: percorso file PDF (default: /opt/nanobot/data/reports/report_YYYYMMDD_HHMMSS.pdf)
    
    Returns:
        filepath: percorso del PDF generato, o None se errore
    """
    import pdfkit
    from datetime import datetime
    import os
    
    try:
        # Genera HTML moderno
        html_content = generate_html_report()
        
        # Default output path
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"/opt/nanobot/data/reports/report_{timestamp}.pdf"
        
        # Opzioni wkhtmltopdf per PDF professionale
        options = {
            'page-size': 'A4',
            'margin-top': '15mm',
            'margin-right': '15mm',
            'margin-bottom': '15mm',
            'margin-left': '15mm',
            'encoding': 'UTF-8',
            'outline': None,
            'outline-depth': 2,
            'enable-local-file-access': None,
            'print-media-type': None,
            'javascript-delay': '1000',  # Aspetta CSS rendering
            'no-outline': None,
        }
        
        # Genera PDF
        pdfkit.from_string(html_content, output_path, options=options)
        
        print(f"[DAILY_REPORT] 📄 Report PDF generato: {output_path}")
        return output_path
        
    except Exception as e:
        print(f"[DAILY_REPORT] ❌ Errore generazione PDF: {e}")
        import traceback
        traceback.print_exc()
        return None


def save_html_report(report_text, raw_html=False):
    """Salva il report come file HTML nell'archivio storico
    
    Args:
        report_text: contenuto del report (markdown o HTML)
        raw_html: se True, salva direttamente senza wrappare (HTML moderno)
    """
    import html as html_mod
    from datetime import datetime

    report_dir = "/opt/nanobot/data/reports"
    os.makedirs(report_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"report_{timestamp}.html"
    filepath = os.path.join(report_dir, filename)

    if raw_html:
        # HTML moderno già pronto: salva direttamente
        html_content = report_text
    else:
        # Converti markdown semplice in HTML (legacy)
        html_content = f"""<!DOCTYPE html>
<html lang="it">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Nanobot Daily Report - {timestamp}</title>
    <style>
        body {{ font-family: 'Segoe UI', sans-serif; background: #0d1117; color: #c9d1d9;
            padding: 40px; max-width: 900px; margin: 0 auto; }}
        .container {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 30px; }}
        h1 {{ color: #58a6ff; border-bottom: 2px solid #30363d; padding-bottom: 10px; }}
        pre {{ background: #0d1117; padding: 20px; border-radius: 6px; overflow-x: auto;
            white-space: pre-wrap; font-family: 'Consolas', monospace; line-height: 1.6; }}
        .footer {{ margin-top: 30px; text-align: center; color: #8b949e; font-size: 0.9em; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ Nanobot SOAR - Daily Report</h1>
        <pre>{html_mod.escape(report_text)}</pre>
        <div class="footer">
            Generato automaticamente da Nanobot SOAR<br>
            {datetime.now().strftime("%d/%m/%Y %H:%M:%S")}
        </div>
    </div>
</body>
</html>"""

    try:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        print(f"[DAILY_REPORT] 💾 Report HTML salvato: {filename}")
        return filename
    except Exception as e:
        print(f"[DAILY_REPORT] ❌ Errore salvataggio HTML: {e}")
        return None


def get_es_alerts_summary_24h(limit=5):
    """Top signature Suricata e breakdown severity ultime 24h"""
    try:
        from modules.secret_loader import get_elastic_pass
        import httpx
        from datetime import timedelta
        
        es_pass = get_elastic_pass()
        if not es_pass:
            return {"total": 0, "signatures": [], "severity": {}}
        
        start = datetime.now() - timedelta(hours=24)
        query = {
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": start.isoformat()}}},
            "aggs": {
                "signatures": {
                    "terms": {"field": "alert.signature.keyword", "size": limit}
                },
                "severity": {
                    "terms": {"field": "alert.severity", "size": 10}
                }
            }
        }
        
        with httpx.Client(verify=False, timeout=10.0) as client:
            r = client.post(
                "https://localhost:9200/.ds-logs-suricata.eve-*/_search",
                json=query, auth=("elastic", es_pass)
            )
            if r.status_code == 200:
                result = r.json()
                total = result.get('hits', {}).get('total', {}).get('value', 0)
                sigs = [(b['key'], b['doc_count']) for b in result.get('aggregations', {}).get('signatures', {}).get('buckets', [])]
                sev = {str(b['key']): b['doc_count'] for b in result.get('aggregations', {}).get('severity', {}).get('buckets', [])}
                return {"total": total, "signatures": sigs, "severity": sev}
    except Exception as e:
        print(f"[DAILY_REPORT] Errore ES summary: {e}")
    return {"total": 0, "signatures": [], "severity": {}}


def get_timeline_summary_7d():
    """Mini heatmap ultimi 7 giorni"""
    try:
        from modules.timeline_engine import get_timeline_engine
        engine = get_timeline_engine()
        data = engine.get_heatmap_data(days=7)
        return {
            "total": data['total_hits'],
            "max_count": data['max_count'],
            "days": data['data']
        }
    except Exception as e:
        print(f"[DAILY_REPORT] Errore timeline: {e}")
        return {"total": 0, "max_count": 0, "days": []}


def get_geo_summary_24h(limit=5):
    """Top paesi attaccanti ultime 24h"""
    try:
        geo_file = os.path.join(DATA_DIR, "geo_stats.json")
        geo = safe_load_json(geo_file, {})
        countries = []
        for country, data in geo.items():
            if isinstance(data, dict):
                count = data.get("count", 0)
                countries.append((country, count))
        countries.sort(key=lambda x: x[1], reverse=True)
        return countries[:limit]
    except Exception as e:
        print(f"[DAILY_REPORT] Errore geo: {e}")
        return []


def get_soar_summary_24h():
    """Azioni SOAR ultime 24h"""
    try:
        bans_file = os.path.join(DATA_DIR, "soar_bans.json")
        bans = safe_load_json(bans_file, {})
        cutoff = datetime.now() - timedelta(hours=24)
        recent = 0
        for ip, ban in bans.items():
            try:
                ts = datetime.fromisoformat(ban.get('banned_at', '').replace('Z', '+00:00'))
                if ts.replace(tzinfo=None) >= cutoff:
                    recent += 1
            except:
                continue
        return {"total_bans": len(bans), "recent_bans": recent}
    except Exception as e:
        print(f"[DAILY_REPORT] Errore SOAR: {e}")
        return {"total_bans": 0, "recent_bans": 0}


def generate_daily_report():
    """Genera il report giornaliero completo"""
    now = datetime.now()
    date_str = now.strftime("%d/%m/%Y %H:%M")
    
    recent_bans, total_bans = get_banned_ips_24h()
    playbook_stats = get_playbook_stats_24h()
    top_ips = get_top_risky_ips(5)
    high_risk_hosts = get_high_risk_hosts(5)
    api_status = get_api_status()
    persona_summary = get_persona_summary()
    top_attackers = get_top_attackers_24h(5)
    es_summary = get_es_alerts_summary_24h(5)
    timeline_summary = get_timeline_summary_7d()
    geo_summary = get_geo_summary_24h(5)
    soar_summary = get_soar_summary_24h()
    
    msg = f"🛡️ *NANOBOT SOAR — Daily Report*\n"
    msg += f"📅 `{date_str}`\n"
    msg += "━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
    
    if top_attackers:
        msg += "🔥 *Top Attackers (24h)*\n"
        for ip, count in top_attackers[:3]:
            msg += f"└ `{ip}` → {count:,} alert\n"
        msg += "\n"
    
    msg += "🚫 *Ban Summary*\n"
    msg += f"└ Storico: *{total_bans}* | Ultime 24h: *{recent_bans}*\n\n"
    
    msg += "🎯 *Playbook Eseguiti (24h)*\n"
    msg += f"└ Totali: *{playbook_stats['total']}* (Reali: {playbook_stats['real']} | Sim: {playbook_stats['simulated']})\n"
    if playbook_stats['top_playbooks']:
        top_names = ", ".join([f"{name} ({count})" for name, count in playbook_stats['top_playbooks'][:2]])
        msg += f"└ Top: {top_names}\n"
    msg += "\n"
    
    if high_risk_hosts:
        msg += "⚠️ *Host ad Alto Rischio*\n"
        for host in high_risk_hosts:
            icon = "🔴" if host['level'] == "CRITICAL" else "🟠"
            msg += f"{icon} `{host['ip']}` → Score: *{host['score']}* ({host['level']})\n"
        msg += "\n"
    
    if top_ips and not high_risk_hosts:
        msg += "⚠️ *Top IP per Risk Score*\n"
        for i, ip_data in enumerate(top_ips[:3], 1):
            level_icon = "🔴" if ip_data['level'] in ["HIGH", "CRITICAL"] else "🟡"
            msg += f"{i}. `{ip_data['ip']}` → Score: *{ip_data['score']}* {level_icon}\n"
        msg += "\n"
    
    if api_status:
        msg += "🔑 *Threat Intelligence API*\n"
        for api_name, status in api_status.items():
            msg += f"└ {api_name}: {status}\n"
        msg += "\n"
    
    msg += "🧠 *Persona UBA*\n"
    msg += f"└ Host tracciati: *{persona_summary['total_hosts']}*\n"
    msg += f"└ Drift medio: *{persona_summary['avg_drift']}*\n\n"

    if es_summary['total'] > 0:
        msg += "🎯 *Suricata Alerts (24h)*\n"
        msg += f"└ Totale: *{es_summary['total']:,}*\n"
        if es_summary['signatures']:
            for sig, count in es_summary['signatures'][:2]:
                sig_short = sig[:40] + "..." if len(sig) > 40 else sig
                msg += f"└ {sig_short} → {count:,}\n"
        if es_summary['severity']:
            sev_items = []
            for sev, count in sorted(es_summary['severity'].items()):
                sev_items.append(f"{sev}:{count}")
            msg += f"└ Severity: {', '.join(sev_items)}\n"
        msg += "\n"

    if timeline_summary['total'] > 0:
        msg += "📈 *Timeline (7gg)*\n"
        msg += f"└ Totale: *{timeline_summary['total']:,}* | Picco: {timeline_summary['max_count']}\n"
        msg += "\n"

    if geo_summary:
        msg += "🌍 *Top Paesi (24h)*\n"
        for country, count in geo_summary[:3]:
            msg += f"└ {country} → {count:,}\n"
        msg += "\n"

    if soar_summary['recent_bans'] > 0:
        msg += "🛡️ *SOAR Actions (24h)*\n"
        msg += f"└ Ban automatici: *{soar_summary['recent_bans']}*\n"
        msg += "\n"

    
    msg += "━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
    msg += "✅ _Sistema operativo e stabile_"
    
    return msg

def send_daily_report():
    """Invia il report giornaliero via Telegram"""
    try:
        from modules.telegram_alert import send_alert
        
        report = generate_daily_report()
        send_alert(report, silent=False)
        save_html_report(generate_html_report(), raw_html=True)
        print(f"[DAILY_REPORT] ✅ Report giornaliero inviato con successo")
        return True
    except Exception as e:
        print(f"[DAILY_REPORT] ❌ Errore invio report: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    print("🚀 Generazione Daily Report di test...")
    print(generate_daily_report())
