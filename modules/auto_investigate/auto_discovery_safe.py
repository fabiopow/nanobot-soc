"""
Auto-Discovery SICURA v1.0

Rimpiazza la vecchia auto_discovery che causava loop.
Caratteristiche:
  - Trigger su alert Suricata critici (severity <= 2)
  - Trigger su IP interni nuovi (non in whitelist)
  - Filtri CDN/DNS/servizi rumore (configurabili)
  - Cooldown 48h per IP
  - Max 3 investigazioni per run
  - Invio messaggio consolidato (anti rate-limit Telegram)

Uso:
    from modules.auto_investigate.auto_discovery_safe import run_safe_discovery
    results = run_safe_discovery()
"""

import json
import re
import ipaddress
import os
from datetime import datetime, timedelta
from collections import Counter
from typing import List, Dict, Set, Optional, Tuple
from pathlib import Path

# Logger
try:
    from modules.auto_investigate.store import logger
except ImportError:
    import logging
    logger = logging.getLogger(__name__)

BASE_DIR = Path("/opt/nanobot")
CONFIG_FILE = BASE_DIR / "config" / "auto_discovery_filters.json"
COOLDOWN_FILE = BASE_DIR / "data" / "auto_discovery_cooldown.json"
EVE_FILE = Path("/var/log/suricata/eve.json")

# Whitelist infrastruttura (hardcoded, non modificabile via auto-discovery)
KNOWN_INTERNAL_IPS = {
    '192.168.1.1', '192.168.1.54', '192.168.1.155',
    '192.168.1.195', '192.168.1.254', '192.168.1.52',
    '127.0.0.1', '::1', '10.8.0.4'
}


def load_filters() -> Dict:
    """Carica filtri da config JSON"""
    if not CONFIG_FILE.exists():
        logger.warning(f"[AutoDiscoverySafe] Config non trovato: {CONFIG_FILE}")
        return {}
    try:
        with open(CONFIG_FILE, 'r') as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"[AutoDiscoverySafe] Errore caricamento config: {e}")
        return {}


def load_cooldown() -> Dict[str, str]:
    """Carica cooldown (IP -> timestamp ISO)"""
    if not COOLDOWN_FILE.exists():
        return {}
    try:
        with open(COOLDOWN_FILE, 'r') as f:
            return json.load(f)
    except Exception:
        return {}


def save_cooldown(data: Dict[str, str]):
    """Salva cooldown"""
    try:
        COOLDOWN_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(COOLDOWN_FILE, 'w') as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        logger.error(f"[AutoDiscoverySafe] Errore salvataggio cooldown: {e}")


def parse_suricata_timestamp(ts_str: str) -> Optional[datetime]:
    """
    Parse timestamp Suricata: '2026-09-24T02:06:24.789016+0200'
    fromisoformat non gestisce +0200 (senza :), quindi normalizzo.
    """
    try:
        # Normalizza +0200 -> +02:00
        if re.search(r'[+-]\d{4}$', ts_str):
            ts_str = ts_str[:-2] + ':' + ts_str[-2:]
        return datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
    except Exception:
        return None


def ip_in_ranges(ip_str: str, ranges: List[str]) -> bool:
    """Verifica se IP è in una lista di subnet CIDR"""
    try:
        ip = ipaddress.ip_address(ip_str)
        for r in ranges:
            try:
                if ip in ipaddress.ip_network(r, strict=False):
                    return True
            except ValueError:
                continue
    except ValueError:
        pass
    return False


def is_internal(ip_str: str) -> bool:
    """IP è in subnet protetta?"""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return False


def is_investigable(ip_str: str) -> bool:
    """IP è investigabile (no link-local IPv6, no loopback, no multicast)"""
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
            return False
        # IPv6 link-local (fe80::/10) = MAC-derived, non host reali
        if isinstance(ip, ipaddress.IPv6Address) and ip.is_link_local:
            return False
        return True
    except ValueError:
        return False


def matches_noise_signature(signature: str, patterns: List[str]) -> bool:
    """Verifica se signature matcha un pattern rumore"""
    for pattern in patterns:
        try:
            if re.search(pattern, signature, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def analyze_eve_stream(lookback_hours: int, filters: Dict) -> Tuple[List[Dict], Dict[str, int], Dict[str, int]]:
    """
    Analizza eve.json in streaming (no RAM eccessiva).
    Ritorna: (alert_critici, counter_ip_interni_nuovi, counter_rumore)
    """
    if not EVE_FILE.exists():
        logger.warning(f"[AutoDiscoverySafe] eve.json non trovato: {EVE_FILE}")
        return [], {}, {}

    cutoff = datetime.now() - timedelta(hours=lookback_hours)
    
    noise_ips = set()
    for category in filters.get("noise_destinations", {}).values():
        if isinstance(category, list):
            noise_ips.update(category)
        elif isinstance(category, dict) and "ranges" in category:
            noise_ips.update(category["ranges"])
    
    noise_sig_patterns = filters.get("noise_signatures", {}).get("patterns", [])
    limits = filters.get("limits", {})
    min_events = limits.get("min_events_for_new_host", 10)
    
    alerts_critical = []
    internal_new_counter = Counter()
    external_dest_counter = Counter()
    
    total_events = 0
    events_in_window = 0
    
    try:
        with open(EVE_FILE, 'r') as f:
            for line in f:
                total_events += 1
                try:
                    entry = json.loads(line.strip())
                except json.JSONDecodeError:
                    continue
                
                ts_str = entry.get('timestamp', '')
                if not ts_str:
                    continue
                ts = parse_suricata_timestamp(ts_str)
                if not ts:
                    continue
                
                # Converti a naive per confronto (ignoro timezone)
                ts_naive = ts.replace(tzinfo=None)
                if ts_naive < cutoff:
                    continue
                
                events_in_window += 1
                event_type = entry.get('event_type', '')
                src_ip = entry.get('src_ip', '')
                dest_ip = entry.get('dest_ip', '')
                
                # Alert critici (severity <= 2)
                if event_type == 'alert':
                    alert = entry.get('alert', {})
                    severity = alert.get('severity', 100)
                    signature = alert.get('signature', '')
                    
                    if severity <= 2:
                        # Filtra signature rumore
                        if matches_noise_signature(signature, noise_sig_patterns):
                            continue
                        
                        alerts_critical.append({
                            'severity': severity,
                            'src_ip': src_ip,
                            'dest_ip': dest_ip,
                            'signature': signature,
                            'timestamp': ts_str
                        })
                
                # Conta IP interni nuovi (src)
                if is_internal(src_ip) and is_investigable(src_ip) and src_ip not in KNOWN_INTERNAL_IPS:
                    internal_new_counter[src_ip] += 1
                
                # Conta destinazioni esterne (per report rumore)
                if dest_ip and not is_internal(dest_ip) and dest_ip not in noise_ips:
                    external_dest_counter[dest_ip] += 1
    
    except Exception as e:
        logger.error(f"[AutoDiscoverySafe] Errore analisi eve.json: {e}")
    
    logger.info(f"[AutoDiscoverySafe] Analisi completa: {events_in_window} eventi in finestra, "
                f"{len(alerts_critical)} alert critici, "
                f"{len(internal_new_counter)} IP interni nuovi")
    
    # Filtra IP interni nuovi per soglia minima
    filtered_internal = {ip: c for ip, c in internal_new_counter.items() if c >= min_events}
    
    return alerts_critical, filtered_internal, dict(external_dest_counter.most_common(10)), events_in_window


def apply_cooldown(candidate_ips: List[str], cooldown_hours: int) -> List[str]:
    """Filtra IP in cooldown"""
    cooldown = load_cooldown()
    now = datetime.now()
    cutoff = now - timedelta(hours=cooldown_hours)
    
    filtered = []
    for ip in candidate_ips:
        last_seen_str = cooldown.get(ip)
        if last_seen_str:
            try:
                last_seen = datetime.fromisoformat(last_seen_str)
                if last_seen > cutoff:
                    logger.info(f"[AutoDiscoverySafe] IP {ip} in cooldown, skip")
                    continue
            except Exception:
                pass
        filtered.append(ip)
    
    return filtered


def update_cooldown(ip_list: List[str]):
    """Aggiorna cooldown per IP investigati"""
    cooldown = load_cooldown()
    now_iso = datetime.now().isoformat()
    for ip in ip_list:
        cooldown[ip] = now_iso
    save_cooldown(cooldown)


def select_candidates(alerts: List[Dict], internal_new: Dict[str, int], max_count: int) -> List[Tuple[str, str, str]]:
    """
    Seleziona candidati da investigare.
    Ritorna: [(ip, reason, evidence), ...]
    """
    candidates = []
    seen = set()
    
    # 1. Priorità: IP con alert critici
    ip_alerts = Counter()
    ip_evidence = {}
    for a in alerts:
        src = a['src_ip']
        if is_internal(src) and is_investigable(src) and src not in KNOWN_INTERNAL_IPS:
            ip_alerts[src] += 1
            if src not in ip_evidence:
                ip_evidence[src] = a['signature']
    
    for ip, count in ip_alerts.most_common():
        if ip not in seen:
            candidates.append((ip, 'critical_alert', f"{count} alert critici: {ip_evidence[ip][:60]}"))
            seen.add(ip)
    
    # 2. IP interni nuovi (seconda priorità)
    for ip, count in sorted(internal_new.items(), key=lambda x: x[1], reverse=True):
        if ip not in seen:
            candidates.append((ip, 'new_internal', f"{count} eventi nelle ultime 24h"))
            seen.add(ip)
    
    return candidates[:max_count]


def send_consolidated_report(candidates: List[Tuple[str, str, str]], stats: Dict):
    """Invia UN SOLO messaggio consolidato con tutti i candidati"""
    try:
        from nanobot import send_message, TELEGRAM_CHAT_ID
    except ImportError:
        logger.error("[AutoDiscoverySafe] Impossibile importare send_message")
        return
    
    if not candidates:
        msg = (
            "🔍 <b>Auto-Discovery Safe - Report</b>\n"
            "━━━━━━━━━━━━━━━━━━━━━━\n"
            f"⏰ {datetime.now().strftime('%d/%m/%Y %H:%M')}\n\n"
            "✅ Nessun nuovo IP da investigare\n"
            f"📊 Eventi analizzati: {stats.get('events_in_window', 0)}\n"
            f"🚨 Alert critici filtrati: {stats.get('critical_alerts', 0)}"
        )
        try:
            send_message(TELEGRAM_CHAT_ID, msg)
        except Exception as e:
            logger.error(f"[AutoDiscoverySafe] Errore invio report vuoto: {e}")
        return
    
    msg_lines = [
        "🔍 <b>Auto-Discovery Safe - Nuovi target</b>",
        "━━━━━━━━━━━━━━━━━━━━━━",
        f"⏰ {datetime.now().strftime('%d/%m/%Y %H:%M')}",
        f"📊 Eventi analizzati: {stats.get('events_in_window', 0)}",
        f"🚨 Alert critici: {stats.get('critical_alerts', 0)}",
        "",
        f"🎯 <b>{len(candidates)} IP da investigare</b>:"
    ]
    
    for ip, reason, evidence in candidates:
        reason_label = {
            'critical_alert': '🚨 Alert critici',
            'new_internal': '🆕 Host interno nuovo'
        }.get(reason, reason)
        msg_lines.append(f"  • <code>{ip}</code> — {reason_label}")
        msg_lines.append(f"    <i>{evidence}</i>")
    
    msg_lines.append("")
    msg_lines.append("🔗 Pipeline: <b>baseline</b>")
    msg_lines.append("⏱️ Cooldown: 48h")
    
    send_message(TELEGRAM_CHAT_ID, "\n".join(msg_lines))


def run_safe_discovery() -> Dict:
    """
    Entry point: esegui auto-discovery sicura.
    Ritorna dict con statistiche dell'esecuzione.
    """
    logger.info("[AutoDiscoverySafe] Avvio run...")
    
    filters = load_filters()
    limits = filters.get("limits", {})
    lookback = limits.get("lookback_hours", 24)
    max_invest = limits.get("max_investigations_per_run", 3)
    cooldown_h = limits.get("cooldown_hours_per_ip", 48)
    
    # Analisi streaming
    alerts, internal_new, top_destinations, events_in_window = analyze_eve_stream(lookback, filters)
    
    # Seleziona candidati
    candidates = select_candidates(alerts, internal_new, max_count=max_invest * 3)
    
    # Filtra IP già in cooldown
    candidate_ips = [c[0] for c in candidates]
    candidate_ips = apply_cooldown(candidate_ips, cooldown_h)
    
    # Rimappa candidati filtrati
    candidates = [c for c in candidates if c[0] in candidate_ips][:max_invest]
    
    stats = {
        'events_in_window': events_in_window,
        'critical_alerts': len(alerts),
        'internal_new': len(internal_new),
        'candidates': len(candidates),
        'candidate_ips': [c[0] for c in candidates]
    }
    
    # Invia report consolidato
    send_consolidated_report(candidates, stats)
    
    # Se ci sono candidati, schedula baseline per ciascuno
    if candidates:
        # FIX: Non schedulo automaticamente via add_schedule per evitare
        # interferenze con schedulazioni manuali. Gli IP candidati vengono
        # solo segnalati su Telegram; l'utente può investigarli manualmente
        # con /baseline <IP> oppure attendere la prossima esecuzione.
        logger.info(f"[AutoDiscoverySafe] {len(candidates)} IP candidati segnalati (no schedulazione auto)")
        
        # Aggiorna cooldown
        update_cooldown([c[0] for c in candidates])
    
    logger.info(f"[AutoDiscoverySafe] Run completato: {len(candidates)} candidati")
    return stats


if __name__ == "__main__":
    # Test manuale
    print("🧪 Esecuzione test auto-discovery safe...")
    result = run_safe_discovery()
    print(f"✅ Risultato: {json.dumps(result, indent=2)}")
