"""
Pipeline specifica per investigazione baseline
Calcola deviazioni dalla baseline storica per un IP
"""
import asyncio
import json
import sqlite3
import os
import logging
from datetime import datetime
from typing import Dict

logger = logging.getLogger(__name__)

DB_PATH = "/opt/nanobot/data/baseline.db"


def get_current_metrics(ip: str) -> Dict[str, float]:
    """
    Recupera metriche correnti per un IP dagli ultimi eventi Suricata.
    Calcola ratio e count per confrontare con baseline storica.
    """
    eve_path = "/var/log/suricata/eve.json"
    
    if not os.path.exists(eve_path):
        return {}
    
    # Conta eventi per protocollo nelle ultime 2 ore
    proto_counts = {}
    total = 0
    alert_count = 0
    
    cutoff = datetime.now().timestamp() - (2 * 3600)  # Ultime 2 ore
    
    try:
        with open(eve_path, 'r') as f:
            for line in f:
                try:
                    event = json.loads(line)
                    ts_str = event.get("timestamp", "").split(".")[0]
                    ts = datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%S").timestamp()
                    
                    if ts < cutoff:
                        continue
                    
                    src_ip = event.get("src_ip")
                    if src_ip != ip:
                        continue
                    
                    total += 1
                    proto = event.get("app_proto", event.get("event_type", "other"))
                    proto_counts[proto] = proto_counts.get(proto, 0) + 1
                    
                    if event.get("event_type") == "alert":
                        alert_count += 1
                
                except (json.JSONDecodeError, ValueError):
                    continue
    except Exception as e:
        logger.error(f"[BaselinePipeline] Errore lettura eve.json: {e}")
        return {}
    
    if total == 0:
        return {}
    
    # Calcola ratio normalizzate
    metrics = {
        "event_count": float(total),
        "alert_count": float(alert_count),
        "dns_ratio": proto_counts.get("dns", 0) / total,
        "tls_ratio": proto_counts.get("tls", 0) / total,
        "http_ratio": proto_counts.get("http", 0) / total,
    }
    
    return metrics


def get_historical_baseline(ip: str) -> Dict[str, Dict]:
    """
    Recupera la baseline storica dalla tabella ip_stats.
    """
    if not os.path.exists(DB_PATH):
        return {}
    
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "SELECT proto, avg_hourly, event_count FROM ip_stats WHERE ip = ?",
            (ip,)
        )
        rows = cur.fetchall()
        conn.close()
        
        return {
            row[0]: {
                "avg_hourly": row[1],
                "event_count": row[2]
            }
            for row in rows
        }
    except Exception as e:
        logger.error(f"[BaselinePipeline] Errore lettura DB baseline: {e}")
        return {}


def analyze_baseline(ip: str) -> str:
    """
    Esegue analisi completa baseline per un IP.
    Ritorna report testuale con deviazioni e z-score.
    """
    try:
        from modules.baseline_engine import analyze_multi_metrics, init_db
        
        # Inizializza la tabella baseline se non esiste
        init_db()
        
        # 1. Recupera metriche correnti
        current = get_current_metrics(ip)
        if not current:
            return f"⚠️ Nessun evento recente per `{ip}` nelle ultime 2 ore.\n\nImpossibile calcolare deviazione dalla baseline."
        
        # 2. Analisi statistica con baseline_engine
        analysis = analyze_multi_metrics(ip, current, use_weekday=True)
        
        # 3. Recupera baseline storica per confronto
        historical = get_historical_baseline(ip)
        
        # 4. Costruisci report
        report = []
        report.append(f"📊 **Baseline Analysis: `{ip}`**")
        report.append("━" * 40)
        report.append(f"🎯 **Global Level**: `{analysis['global_level']}`")
        report.append(f"📈 **Avg Z-Score**: `{analysis['avg_z']}`")
        report.append("")
        
        # Metriche dettagliate
        report.append("**Metriche Analizzate**:")
        for metric, data in analysis.get("metrics", {}).items():
            level = data.get("level", "UNKNOWN")
            z = data.get("z", 0)
            value = current.get(metric, 0)
            
            # Emoji per livello
            emoji = {
                "NORMAL": "🟢",
                "MEDIUM": "🟡",
                "HIGH": "🟠",
                "CRITICAL": "🔴",
                "LEARNING": "🔵"
            }.get(level, "⚪")
            
            # Valore storico se disponibile
            hist_info = ""
            if metric in historical:
                avg = historical[metric].get("avg_hourly", 0)
                hist_info = f" (baseline: {avg:.2f}/h)"
            
            report.append(f"{emoji} **{metric}**: `{value:.3f}`{hist_info} (z: `{z}`) → `{level}`")
        
        report.append("")
        
        # Alert se ci sono deviazioni significative
        if analysis["global_level"] in ["HIGH", "CRITICAL"]:
            report.append("⚠️ **ATTENZIONE**: Rilevate deviazioni significative dalla baseline!")
            report.append(f"Z-score medio: `{analysis['avg_z']}`")
            report.append("Si consiglia investigazione approfondita.")
            report.append("")
            report.append(f"👉 Usa: `/auto_investigate run {ip}`")
        elif analysis["global_level"] == "LEARNING":
            report.append("📚 **Modalità Apprendimento**: Non ci sono ancora dati storici sufficienti.")
            report.append("La baseline si stabilizzerà dopo alcuni giorni di osservazione.")
        else:
            report.append("✅ **Comportamento Normale**: Nessuna deviazione significativa rilevata.")
        
        report.append("━" * 40)
        
        return "\n".join(report)
    
    except Exception as e:
        logger.error(f"[BaselinePipeline] Errore analisi: {e}", exc_info=True)
        return f"❌ Errore durante analisi baseline: {str(e)[:200]}"


async def run_baseline_pipeline(target: str) -> Dict[str, str]:
    """
    Esegue la pipeline completa per investigazione baseline.
    """
    logger.info(f"[BaselinePipeline] Avvio analisi baseline su {target}")
    
    try:
        # Esegui analisi in thread separato (operazioni I/O)
        result = await asyncio.wait_for(
            asyncio.to_thread(analyze_baseline, target),
            timeout=60
        )
        
        return {"baseline_analysis": result}
    
    except asyncio.TimeoutError:
        logger.warning(f"[BaselinePipeline] Timeout analisi {target}")
        return {"baseline_analysis": "⏱️ Timeout dopo 60s"}
    
    except Exception as e:
        logger.error(f"[BaselinePipeline] Errore: {e}", exc_info=True)
        return {"baseline_analysis": f"❌ Errore: {str(e)[:100]}"}
