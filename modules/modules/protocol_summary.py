# modules/protocol_summary.py
# Engine per la Dashboard XDR - Persona Aware (v4.6.1 - Stable)

import logging
from modules.intelligence import load_events
from modules.profile import calculate_dns_anomaly

logger = logging.getLogger("nanobot")

def get_xdr_protocol_health(minutes=60):
    """
    Analizza il traffico recente per fornire un report aggregato 
    dello stato dei protocolli per la Dashboard XDR.
    Applica filtri anti-rumore e normalizzazione delle metriche.
    """
    try:
        # 1. Carichiamo gli eventi recenti
        events = load_events(minutes=minutes)
        if not events:
            return "🧬 **Protocol Health**: `⚪ NO DATA`"

        # 2. Raggruppiamo per IP sorgente (con filtraggio rumore loopback/broadcast)
        hosts_data = {}
        for ev in events:
            src = ev.get('src_ip')
            
            # Filtro anti-rumore: ignoriamo traffico locale e broadcast
            if not src or src.startswith(("127.", "0.", "::1", "255.", "ff02")):
                continue
            
            if src in ("0.0.0.0", "broadcast"):
                continue

            if src not in hosts_data: 
                hosts_data[src] = []
            hosts_data[src].append(ev)

        critical_hosts = []
        stealth_count = 0
        total_ratio = 0
        dns_active_hosts = 0

        # 3. Applichiamo il motore Persona v4.6 a ogni host attivo
        for ip, ip_events in hosts_data.items():
            ratio, status, reasons = calculate_dns_anomaly(ip_events)
            
            if "CRITICO" in status:
                # FIX v4.6.1: Se la lista reasons è vuota ma lo status è CRITICO, 
                # iniettiamo un tag descrittivo basato sull'evidenza numerica.
                if not reasons:
                    if ratio > 0.4:
                        reasons = ["HIGH-DNS-VOLUME"]
                    else:
                        reasons = ["BEHAVIORAL-ANOMALY"]
                critical_hosts.append((ip, reasons))
            
            if "STEALTH" in status:
                stealth_count += 1
            
            # NORMALIZZAZIONE RATIO: 
            # Evitiamo che host con ratio estremi (es. 10.0) sballino la media globale.
            # In un contesto sano, il ratio non dovrebbe superare 1.0 (1 query per 1 flow).
            capped_ratio = min(ratio, 1.0)
            if ratio > 0:
                total_ratio += capped_ratio
                dns_active_hosts += 1

        # 4. Generazione Output per XDR Summary
        lines = []
        lines.append("🧬 **Protocol Integrity (Persona v4.6.1)**")
        
        if critical_hosts:
            lines.append(f" • 🔴 **Anomaly Detected**: `{len(critical_hosts)} host`")
            # Mostriamo i primi 2 host critici con i relativi motivi corretti
            for ip, r_tags in critical_hosts[:2]:
                tag_str = ", ".join(r_tags)
                lines.append(f"   👉 `{ip}`: `[{tag_str}]`")
        else:
            lines.append(" • ✅ **DNS/TLS Patterns**: `NOMINALI` balance")

        if stealth_count > 0:
            lines.append(f" • 🕵️ **Stealth Activity**: `{stealth_count} host` (No-DNS traffic)")

        # Calcolo Media Aggregata normalizzata
        if dns_active_hosts > 0:
            avg_ratio = total_ratio / dns_active_hosts
            lines.append(f" • 📊 **Network DNS Ratio**: `{avg_ratio:.2f}` (avg)")
        else:
            lines.append(" • 📊 **Network DNS Ratio**: `0.00` (no activity)")

        return "\n".join(lines)

    except Exception as e:
        if 'logger' in globals():
            logger.error(f"Errore critico in protocol_summary: {e}")
        return f"🧬 **Protocol Health**: `❌ ERROR ({type(e).__name__})`"

def build_protocol_summary(packets, ja3, ja3s, extracted):
    """
    Funzione legacy mantenuta per compatibilità con vecchi moduli.
    """
    return {}
