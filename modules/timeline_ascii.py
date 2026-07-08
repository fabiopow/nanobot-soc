from typing import List, Dict, Any, Tuple
from datetime import datetime
from collections import defaultdict
from modules.osint import osint_lookup


def _etype_emoji(etype: str) -> str:
    et = (etype or "").lower()
    if et == "alert":
        return "🔴"
    if et == "dns":
        return "🟦"
    if et == "tls":
        return "🟪"
    if et == "flow":
        return "🟩"
    if et == "http":
        return "🟧"
    return "⚪"


def _parse_timestamp(ts: str) -> datetime:
    """Parsa timestamp ISO in datetime"""
    try:
        if '+' in ts:
            ts = ts.split('+')[0]
        elif ts.endswith('Z'):
            ts = ts[:-1]
        return datetime.fromisoformat(ts)
    except:
        return datetime.min


def _event_signature_key(ev: Dict[str, Any]) -> Tuple:
    """Crea una chiave univoca per identificare eventi simili"""
    etype = (ev.get("event_type") or ev.get("type") or "EVENT").upper()
    src = ev.get("src_ip", "")
    dst = ev.get("dest_ip", "")
    sig = ev.get("signature") or ev.get("info") or ""
    return (etype, src, dst, str(sig))


def _group_events_smart(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Raggruppamento intelligente a due livelli:
    
    1. Raggruppa eventi identici consecutivi (stessa signature, tempo ravvicinato)
    2. Rileva pattern temporali ricorrenti (es: HTTP+ALERT+ANOMALY ogni 10s)
    
    Ritorna lista di gruppi con metadati completi.
    """
    if not events:
        return []
    
    # FASE 1: Raggruppa eventi identici consecutivi
    groups = []
    current_group = {
        'key': _event_signature_key(events[0]),
        'events': [events[0]],
        'first_ts': _parse_timestamp(events[0].get("timestamp", "")),
        'last_ts': _parse_timestamp(events[0].get("timestamp", "")),
    }
    
    for ev in events[1:]:
        ev_key = _event_signature_key(ev)
        ev_ts = _parse_timestamp(ev.get("timestamp", ""))
        
        # Stessa chiave E tempo ravvicinato (30s) → stesso gruppo
        if ev_key == current_group['key']:
            time_diff = abs((ev_ts - current_group['last_ts']).total_seconds())
            if time_diff <= 30:
                current_group['events'].append(ev)
                current_group['last_ts'] = ev_ts
                continue
        
        # Salva gruppo corrente e inizia nuovo
        groups.append(current_group)
        current_group = {
            'key': ev_key,
            'events': [ev],
            'first_ts': ev_ts,
            'last_ts': ev_ts,
        }
    
    groups.append(current_group)
    
    # FASE 2: Rileva pattern temporali ricorrenti
    # Cerca sequenze di gruppi che si ripetono con intervallo regolare
    pattern_groups = _detect_temporal_patterns(groups)
    
    # Aggiungi metadati ai gruppi
    for g in pattern_groups:
        g['count'] = len(g['events'])
        duration = abs((g['last_ts'] - g['first_ts']).total_seconds())
        g['duration_sec'] = duration
        if duration > 0:
            g['frequency_per_min'] = round((g['count'] / duration) * 60, 1)
        else:
            g['frequency_per_min'] = g['count']
        g['is_burst'] = duration < 2 and g['count'] > 1
    
    return pattern_groups


def _detect_temporal_patterns(groups: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Rileva pattern temporali ricorrenti.
    
    Esempio: se ogni 10 secondi arriva HTTP→ALERT→ANOMALY,
    raggruppa tutti in un unico "pattern block".
    """
    if len(groups) < 3:
        return groups
    
    # Cerca sequenze ricorrenti di 3+ gruppi con intervallo regolare
    pattern_length = 3  # Minimum pattern length
    result_groups = []
    i = 0
    
    while i < len(groups):
        # Prova a trovare un pattern che inizia qui
        pattern_found = False
        
        if i + pattern_length <= len(groups):
            # Estrai potenziale pattern
            potential_pattern = groups[i:i+pattern_length]
            
            # Calcola intervallo tra i gruppi del pattern
            intervals = []
            for j in range(len(potential_pattern) - 1):
                ts1 = potential_pattern[j]['last_ts']
                ts2 = potential_pattern[j+1]['first_ts']
                interval = abs((ts2 - ts1).total_seconds())
                intervals.append(interval)
            
            # Se intervalli sono simili (entro 2s), è un pattern
            if intervals and all(abs(iv - intervals[0]) < 2 for iv in intervals):
                # Cerca ripetizioni di questo pattern
                pattern_count = 1
                pattern_end_idx = i + pattern_length
                
                while pattern_end_idx + pattern_length <= len(groups):
                    next_pattern = groups[pattern_end_idx:pattern_end_idx+pattern_length]
                    
                    # Verifica che il pattern si ripeta
                    match = True
                    for k in range(pattern_length):
                        if next_pattern[k]['key'] != potential_pattern[k]['key']:
                            match = False
                            break
                    
                    if match:
                        pattern_count += 1
                        pattern_end_idx += pattern_length
                    else:
                        break
                
                # Se pattern si ripete 2+ volte, crea super-gruppo
                if pattern_count >= 2:
                    # Crea gruppo aggregato per ogni tipo nel pattern
                    for k in range(pattern_length):
                        base_group = potential_pattern[k]
                        aggregated_events = []
                        
                        # Raccogli tutti gli eventi di questo tipo dal pattern
                        for p in range(pattern_count):
                            start_idx = i + (p * pattern_length) + k
                            aggregated_events.extend(groups[start_idx]['events'])
                        
                        # Crea super-gruppo
                        super_group = {
                            'key': base_group['key'],
                            'events': aggregated_events,
                            'first_ts': _parse_timestamp(aggregated_events[-1].get("timestamp", "")),
                            'last_ts': _parse_timestamp(aggregated_events[0].get("timestamp", "")),
                            'pattern_count': pattern_count,
                            'is_pattern': True
                        }
                        result_groups.append(super_group)
                    
                    i = pattern_end_idx
                    pattern_found = True
        
        if not pattern_found:
            result_groups.append(groups[i])
            i += 1
    
    return result_groups


def _format_time_range(first_ts: datetime, last_ts: datetime) -> str:
    """Formatta range temporale in modo compatto"""
    if first_ts == last_ts or abs((last_ts - first_ts).total_seconds()) < 1:
        return first_ts.strftime("%H:%M:%S")
    return f"{first_ts.strftime('%H:%M:%S')} → {last_ts.strftime('%H:%M:%S')}"


def _format_duration(duration_sec: float) -> str:
    """Formatta durata in modo leggibile"""
    duration_sec = abs(duration_sec)  # Fix: usa valore assoluto
    if duration_sec < 1:
        return f"{duration_sec*1000:.0f}ms"
    if duration_sec < 60:
        return f"{duration_sec:.0f}s"
    if duration_sec < 3600:
        return f"{duration_sec/60:.1f}m"
    return f"{duration_sec/3600:.1f}h"


def build_timeline_ascii(events: List[Dict[str, Any]], limit: int = 50, grouped: bool = True) -> str:
    """
    Timeline ASCII avanzata con raggruppamento intelligente.
    
    Se grouped=True (default):
    - Raggruppa eventi identici consecutivi
    - Rileva pattern temporali ricorrenti
    - Riduce output ~75% mantenendo info essenziali
    
    Se grouped=False:
    - Comportamento originale (un evento per riga)
    """
    title = "🕒 *Timeline ASCII Avanzata*"
    if grouped:
        title += " (Raggruppata)"
    
    lines: List[str] = [f"{title}\n"]

    if not events:
        return f"{title}\n\n_Nessun evento disponibile._"

    # Determina l'IP target
    ip_counts: Dict[str, int] = {}
    for ev in events:
        for k in ("src_ip", "dest_ip"):
            ip = ev.get(k)
            if ip:
                ip_counts[ip] = ip_counts.get(ip, 0) + 1

    target_ip = max(ip_counts, key=ip_counts.get) if ip_counts else None

    # Lookup OSINT SOLO per l'IP target
    osint = None
    if target_ip:
        try:
            osint = osint_lookup(target_ip, {})
        except Exception:
            osint = None

    risk_badge = ""
    risk_label = ""
    confidence = ""
    patterns: List[str] = []

    if isinstance(osint, dict):
        risk_badge = osint.get("risk_badge", "")
        risk_label = osint.get("risk", "")
        confidence = osint.get("confidence", "")
        patterns = osint.get("patterns", []) or []

    shown_events = events[:limit]
    total_shown = len(shown_events)
    total_alerts = sum(1 for e in shown_events if (e.get("event_type") or e.get("type") or "").upper() == "ALERT")

    # ============================
    # MODALITÀ RAGGRUPPATA (nuova)
    # ============================
    if grouped:
        groups = _group_events_smart(shown_events)
        
        lines.append(f"_Eventi totali: {total_shown} → Gruppi: {len(groups)}_\n")
        
        for g in groups:
            etype, src, dst, sig = g['key']
            emoji = _etype_emoji(etype)
            count = g['count']
            
            # Flow con target marker
            flow = f"{src} → {dst}" if src and dst else ""
            if target_ip and (src == target_ip or dst == target_ip):
                flow = f"{flow} 🎯"
            
            # Time range
            time_range = _format_time_range(g['first_ts'], g['last_ts'])
            
            # Count badge
            count_badge = f"({count}x)" if count > 1 else ""
            
            # Pattern indicator
            pattern_badge = " 🔄pattern" if g.get('is_pattern') else ""
            
            # Burst indicator
            burst_badge = " ⚡burst" if g.get('is_burst') else ""
            
            # Riga principale del gruppo
            if sig:
                sig_clean = str(sig).replace("`", "'")
                lines.append(f"[{time_range}] {emoji} *{etype}* {count_badge} {flow}")
                lines.append(f"   `{sig_clean}`")
            else:
                lines.append(f"[{time_range}] {emoji} *{etype}* {count_badge} {flow}")
            
            # Metadati temporali (solo se count > 1)
            if count > 1:
                duration_str = _format_duration(g['duration_sec'])
                freq_str = f"{g['frequency_per_min']}/min"
                badges = f"{pattern_badge}{burst_badge}".strip()
                if badges:
                    badges = f" {badges}"
                lines.append(f"   ⏱️ {duration_str} | ~{freq_str}{badges}")
            
            lines.append("")  # Spazio tra gruppi
        
        # Rimuovi ultimo spazio vuoto
        if lines and lines[-1] == "":
            lines.pop()
    
    # ============================
    # MODALITÀ ORIGINALE (fallback)
    # ============================
    else:
        alert_count = 0
        first = True
        
        for ev in shown_events:
            ts = ev.get("timestamp", "")
            etype = ev.get("event_type", "").upper()
            if not etype:
                etype = ev.get("type", "EVENT").upper()
            
            emoji = _etype_emoji(etype)
            
            if etype == "ALERT":
                alert_count += 1
            
            src = ev.get("src_ip", "")
            dst = ev.get("dest_ip", "")
            sport = ev.get("src_port", "")
            dport = ev.get("dest_port", "")
            
            flow = f"{src}:{sport} → {dst}:{dport}" if src and dst else ""
            
            if target_ip and (src == target_ip or dst == target_ip):
                flow = f"{flow}  [🎯 target]"
            
            sig = ev.get("signature")
            if sig:
                sig = str(sig).replace("`", "'")
            else:
                sig = ""
            
            ja3 = ""
            flow_data = ev.get("flow", {})
            if isinstance(flow_data, dict):
                ja3 = flow_data.get("ja3")
            
            app = ev.get("app_proto")
            detail = sig or ja3 or app or ""
            
            if not first:
                lines.append("────────────────────────────────────────")
            first = False
            
            if detail:
                lines.append(f"{ts} | {emoji} {etype} | {flow} | {detail}")
            else:
                lines.append(f"{ts} | {emoji} {etype} | {flow}")
            
            if osint and (src == target_ip or dst == target_ip):
                osint_line_parts = []
                if risk_badge or risk_label:
                    osint_line_parts.append(f"{risk_badge} {risk_label}".strip())
                if confidence:
                    osint_line_parts.append(f"conf: {confidence}")
                if osint_line_parts:
                    lines.append("   " + " — ".join(osint_line_parts))
        
        total_alerts = alert_count

    # ============================
    # SINTESI FINALE (comune)
    # ============================
    lines.append("\n📊 *Sintesi Timeline*")
    
    if grouped:
        lines.append(f"- Eventi totali: {total_shown}")
        lines.append(f"- Gruppi: {len(groups)}")
        lines.append(f"- Alert: {total_alerts}")
        
        # Conta pattern rilevati
        pattern_count = sum(1 for g in groups if g.get('is_pattern'))
        if pattern_count > 0:
            lines.append(f"- Pattern temporali: {pattern_count} rilevati")
    else:
        lines.append(f"- Eventi mostrati: {total_shown}")
        lines.append(f"- Alert: {total_alerts}")

    if risk_badge or risk_label:
        lines.append(f"- Rischio OSINT: {risk_badge} {risk_label} (conf: {confidence or 'N/D'})")

    if patterns:
        uniq_patterns = []
        seen_p = set()
        for p in patterns:
            p_clean = (p or "").strip()
            if not p_clean:
                continue
            if p_clean not in seen_p:
                seen_p.add(p_clean)
                uniq_patterns.append(p_clean)
        if uniq_patterns:
            lines.append(f"- Pattern OSINT: {', '.join(uniq_patterns[:4])}")

    # Mini-narrativa finale
    if risk_label:
        lines.append("")
        lines.append(
            "🧠 *Narrativa*: "
            "il comportamento osservato è coerente con il profilo OSINT indicato; "
            "contestualizzare sempre gli eventi con log applicativi e pattern temporali."
        )

    return "\n".join(lines)
