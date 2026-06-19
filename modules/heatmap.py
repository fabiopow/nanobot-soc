import datetime
import logging
from collections import Counter

logger = logging.getLogger("nanobot")

def build_heatmap(events, target_ip=None):
    if not events:
        logger.warning("[HEATMAP] Nessun evento ricevuto")
        return []

    hours = Counter()
    for ev in events:
        if not isinstance(ev, dict): continue
        
        # --- FILTRO IP (Se specificato) ---
        if target_ip:
            src = ev.get("src_ip")
            dst = ev.get("dest_ip")
            if src != target_ip and dst != target_ip:
                continue
            # Rimozione rumore self-traffic per l'IP target
            if src == dst:
                continue

        # Recupero Timestamp
        ts = ev.get("timestamp") or ev.get("_source", {}).get("timestamp")
        if not ts: continue

        try:
            clean_ts = ts.replace("Z", "+00:00").split(".")[0]
            dt = datetime.datetime.fromisoformat(clean_ts)
            hours[dt.hour] += 1
        except:
            continue

    return sorted(hours.items(), key=lambda x: x[0])

def format_heatmap(data, target_ip=None):
    if not data:
        return f"⚠️ *Heatmap vuota* per {target_ip if target_ip else 'il dataset'}."

    title = f"📊 *Heatmap Attività* - `{target_ip}`" if target_ip else "📊 *Heatmap Attività Globale*"
    lines = [f"{title}\n"]

    # Convertiamo data in un dizionario per accesso rapido
    data_dict = dict(data)
    
    # Calcoliamo il max_count basandoci su tutte le 24 ore per mantenere la scala coerente
    max_count = max(data_dict.values()) if data_dict else 1
    total_events = sum(data_dict.values())

    # Cicliamo su tutte le 24 ore
    for hour in range(24):
        count = data_dict.get(hour, 0) # Se l'ora non esiste, mettiamo 0
        
        scale = 10
        bar_len = int((count / max_count) * scale) if max_count > 0 else 0
        bar = "█" * bar_len + "░" * (scale - bar_len)
        
        # Mostriamo solo le ore con traffico o le ore recenti per non fare spam? 
        # Qui le stampiamo tutte per completezza
        lines.append(f"`{hour:02d}:00` {bar} `{count:6d}`")

    lines.append(f"\n📈 *Totale eventi analizzati:* `{total_events}`")
    return "\n".join(lines)
