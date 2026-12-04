"""
Persona Evolution Engine
Trasforma il motore Persona da istantaneo a storico + predittivo.
Registra ogni stato comportamentale nel tempo, rileva shift, calcola trend.
"""
import os
import json
import re
from datetime import datetime, timedelta
from logger import logger

HISTORY_DIR = "/opt/nanobot/cache/persona_history"

# Ordine di gravità degli stati, usato per calcolare la direzione del trend
STATUS_SEVERITY = {
    "NOMINALE": 0,
    "LOW_COVERAGE": 1,
    "STEALTH_C2": 2,
}


def _normalize_status(persona_status):
    """
    persona_status arriva come '🟢 NOMINALE', '🟠 LOW_COVERAGE', '🔴 STEALTH_C2'.
    Estrae solo la parte testuale, senza emoji, per confronti affidabili.
    """
    if not persona_status:
        return "UNKNOWN"
    match = re.search(r"[A-Z_0-9]+", persona_status)
    return match.group(0) if match else "UNKNOWN"


def _history_path(ip):
    return os.path.join(HISTORY_DIR, f"{ip}.jsonl")


def record_persona_state(ip, persona_status, dns_ratio, score, psi_v2=None):
    """
    Appende un nuovo stato comportamentale alla timeline dell'IP.
    Scrittura append-only in formato JSON Lines: ogni riga è uno snapshot
    indipendente, non serve riscrivere l'intero file ad ogni chiamata.
    
    Args:
        psi_v2: PSI v2 score (opzionale, calcolato da persona_stability_v2)
    """
    try:
        os.makedirs(HISTORY_DIR, exist_ok=True)
        entry = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "persona_status": persona_status,
            "dns_ratio": dns_ratio,
            "score": score,
        }
        if psi_v2 is not None:
            entry["psi_v2"] = psi_v2
        with open(_history_path(ip), "a") as f:
            f.write(json.dumps(entry) + "\n")
        return True
    except Exception as e:
        logger.error(f"[PERSONA_EVOLUTION] Errore scrittura history per {ip}: {e}")
        return False


def load_persona_history(ip, max_days=30):
    """
    Carica la timeline comportamentale di un IP, più recente per ultimo.
    max_days=None per caricare tutto senza filtro di retention.
    """
    path = _history_path(ip)
    if not os.path.exists(path):
        return []

    cutoff = None
    if max_days is not None:
        cutoff = datetime.now() - timedelta(days=max_days)

    history = []
    try:
        with open(path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    logger.warning(f"[PERSONA_EVOLUTION] Riga corrotta ignorata in {path}")
                    continue

                if cutoff is not None:
                    try:
                        ts = datetime.strptime(entry["timestamp"], "%Y-%m-%d %H:%M:%S")
                        if ts < cutoff:
                            continue
                    except (KeyError, ValueError):
                        pass

                history.append(entry)
    except Exception as e:
        logger.error(f"[PERSONA_EVOLUTION] Errore lettura history per {ip}: {e}")
        return []

    return history


def detect_shifts(history):
    """
    Identifica i cambi di stato comportamentale nella timeline.
    Ritorna una lista di dict: {"from": ..., "to": ..., "timestamp": ...}
    Confronta solo stati consecutivi diversi tra loro (ignora ripetizioni).
    """
    shifts = []
    if not history or len(history) < 2:
        return shifts

    prev_status = _normalize_status(history[0]["persona_status"])
    for entry in history[1:]:
        curr_status = _normalize_status(entry["persona_status"])
        if curr_status != prev_status:
            shifts.append({
                "from": prev_status,
                "to": curr_status,
                "timestamp": entry.get("timestamp", "N/A"),
            })
        prev_status = curr_status

    return shifts


def calculate_trend(history):
    """
    Calcola statistiche di trend sulla timeline:
    - media e deviazione standard del dns_ratio
    - direzione del trend (peggioramento/miglioramento/stabile)
    - stabilità comportamentale (quante volte cambia stato)
    - pattern ricorrenti semplici (oscillazione tra due stati)
    """
    if not history:
        return {
            "avg_dns_ratio": None,
            "stddev_dns_ratio": None,
            "direction": "insufficient_data",
            "stability": "insufficient_data",
            "pattern": None,
        }

    ratios = [h.get("dns_ratio", 0) for h in history if h.get("dns_ratio") is not None]
    avg_ratio = sum(ratios) / len(ratios) if ratios else 0
    variance = sum((r - avg_ratio) ** 2 for r in ratios) / len(ratios) if ratios else 0
    stddev = variance ** 0.5

    first_sev = STATUS_SEVERITY.get(_normalize_status(history[0]["persona_status"]), 0)
    last_sev = STATUS_SEVERITY.get(_normalize_status(history[-1]["persona_status"]), 0)

    if last_sev > first_sev:
        direction = "peggioramento progressivo"
    elif last_sev < first_sev:
        direction = "miglioramento progressivo"
    else:
        direction = "stabile"

    shifts = detect_shifts(history)
    shift_ratio = len(shifts) / max(len(history) - 1, 1)
    if shift_ratio == 0:
        stability = "stabile"
    elif shift_ratio < 0.3:
        stability = "moderatamente stabile"
    else:
        stability = "instabile"

    pattern = None
    if len(shifts) >= 3:
        pairs = [(s["from"], s["to"]) for s in shifts]
        if len(set(pairs)) <= 2 and len(pairs) >= 3:
            pattern = "oscillazione ricorrente (possibile beaconing/evasione)"
    if pattern is None and shift_ratio >= 0.5:
        pattern = "escalation rapida"

    return {
        "avg_dns_ratio": round(avg_ratio, 3),
        "stddev_dns_ratio": round(stddev, 3),
        "direction": direction,
        "stability": stability,
        "pattern": pattern,
    }


def generate_evolution_report(ip, max_days=30, limit_display=10):
    """
    Produce un report SOC-grade testuale sull'evoluzione comportamentale di un IP.
    """
    history = load_persona_history(ip, max_days=max_days)

    if not history:
        return f"📈 *Persona Evolution Report — {ip}*\nNessuno storico disponibile per questo IP."

    shifts = detect_shifts(history)
    trend = calculate_trend(history)

    lines = [f"📈 *Persona Evolution Report — {ip}*", "━" * 30]

    for entry in reversed(history[-limit_display:]):
        ts = entry.get("timestamp", "N/A")
        status = entry.get("persona_status", "N/A")
        ratio = entry.get("dns_ratio", "N/A")
        lines.append(f"{ts} → {status} ({ratio})")

    # Mini-timeline ASCII aggiuntiva (visualizzazione compatta)
    if history:
        lines.append("")
        lines.append("📊 *Timeline Visiva:*")
        lines.append("```")
        
        # Calcola range temporale
        timestamps = [e.get('timestamp', '') for e in history if e.get('timestamp')]
        if timestamps:
            first_ts = min(timestamps)[:10]  # YYYY-MM-DD
            last_ts = max(timestamps)[:10]
            
            # Crea barra di progresso basata sui ratio
            ratios = []
            for e in history:
                r = e.get('dns_ratio', 0)
                if isinstance(r, (int, float)):
                    ratios.append(float(r))
            
            avg_ratio = sum(ratios) / len(ratios) if ratios else 0
            
            # Barra di 20 caratteri
            bar_length = 20
            filled = int(avg_ratio * bar_length)
            bar = "█" * filled + "░" * (bar_length - filled)
            
            lines.append(f"{first_ts} {bar} {last_ts}")
            lines.append(f"         DNS Ratio medio: {avg_ratio:.2f}")
            
            # Aggiungi marker per shift importanti
            if shifts:
                lines.append(f"         ⚠️ {len(shifts)} shift rilevati")
        
        lines.append("```")

    lines.append("")
    if shifts:
        # Mostra solo gli ultimi 5 shift unici per evitare muri di testo ripetitivi
        unique_shifts = []
        seen = set()
        for s in reversed(shifts):
            shift_str = f"{s['from']} → {s['to']}"
            if shift_str not in seen:
                seen.add(shift_str)
                unique_shifts.insert(0, shift_str)
                if len(unique_shifts) >= 5:
                    break
        
        lines.append("⚠️ *Ultimi shift rilevati:*")
        for s in unique_shifts:
            lines.append(f"• {s}")
    else:
        lines.append("✅ Nessuno shift comportamentale rilevato.")

    lines.append("")
    lines.append(f"🔮 *Trend:* {trend['direction']}")
    lines.append(f"📊 Stabilità: {trend['stability']}")
    if trend["avg_dns_ratio"] is not None:
        lines.append(f"📉 DNS Ratio medio: {trend['avg_dns_ratio']} (σ={trend['stddev_dns_ratio']})")
    if trend["pattern"]:
        lines.append(f"🧬 Pattern: {trend['pattern']}")

    return "\n".join(lines)


def check_critical_shift(ip, history=None):
    """
    Controlla se l'ultimo shift registrato è un'escalation critica
    (es. LOW_COVERAGE -> STEALTH_C2) e ritorna un messaggio di alert
    proattivo se sì, altrimenti None.
    Va chiamata subito dopo record_persona_state().
    """
    if history is None:
        history = load_persona_history(ip)

    shifts = detect_shifts(history)
    if not shifts:
        return None

    last_shift = shifts[-1]
    critical_transitions = {
        ("LOW_COVERAGE", "STEALTH_C2"),
        ("NOMINALE", "STEALTH_C2"),
    }

    if (last_shift["from"], last_shift["to"]) in critical_transitions:
        return (
            f"🚨 <b>Persona Shift Detected</b>\n"
            f"{ip} → {last_shift['from']} → {last_shift['to']}\n"
            f"⏱️ {last_shift['timestamp']}"
        )
    return None


def cleanup_old_history(max_days=30):
    """
    Rimuove entry più vecchie di max_days da tutti i file JSONL.
    Ritorna il numero di entry rimosse.
    """
    try:
        if not os.path.exists(HISTORY_DIR):
            return 0
        
        cutoff = datetime.now() - timedelta(days=max_days)
        total_removed = 0
        
        for filename in os.listdir(HISTORY_DIR):
            if not filename.endswith(".jsonl"):
                continue
            
            filepath = os.path.join(HISTORY_DIR, filename)
            kept_entries = []
            removed_count = 0
            
            with open(filepath, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                        ts = datetime.strptime(entry["timestamp"], "%Y-%m-%d %H:%M:%S")
                        if ts >= cutoff:
                            kept_entries.append(line)
                        else:
                            removed_count += 1
                    except (json.JSONDecodeError, KeyError, ValueError):
                        # Entry malformata, la rimuovo
                        removed_count += 1
            
            # Riscrivo il file solo se ho rimosso qualcosa
            if removed_count > 0:
                with open(filepath, "w") as f:
                    f.write("\n".join(kept_entries) + "\n" if kept_entries else "")
                total_removed += removed_count
        
        logger.info(f"[PERSONA_EVOLUTION] Cleanup completato: {total_removed} entry rimosse")
        return total_removed
    except Exception as e:
        logger.error(f"[PERSONA_EVOLUTION] Errore cleanup: {e}")
        return 0
