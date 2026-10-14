import ipaddress
import requests
import os
from datetime import datetime, timedelta
import modules.net_utils as net_utils
# Import moduli interni
from modules.timeline_ascii import build_timeline_ascii
from modules.story_mode import build_story
from modules.intelligence import load_events
from modules.timeline_correlate import build_timeline_correlate

# Mappatura MITRE
MITRE_MAP = {
    "ET SCAN": ("TA0007", "T1046", "Network Service Scanning"),
    "Nmap": ("TA0007", "T1046", "Network Service Scanning"),
    "FTP Brute-Force": ("TA0006", "T1110", "Brute Force"),
    "Brute Force": ("TA0006", "T1110", "Brute Force"),
    "JA3 Hash": ("TA0005", "T1071", "Application Layer Protocol"),
    "DNS Query": ("TA0007", "T1046", "Discovery / DNS"),
}

# --- FUNZIONI DI UTILITÀ ---

def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value))
        return True
    except: return False

def _is_private(ip_str: str) -> bool:
    if not ip_str or ip_str == "unknown": return False
    return net_utils.is_internal_traffic(ip_str)

def _parse_time_window(token: str):
    try:
        if token.endswith("m"): return timedelta(minutes=int(token[:-1]))
        if token.endswith("h"): return timedelta(hours=int(token[:-1]))
        if token.endswith("d"): return timedelta(days=int(token[:-1]))
    except: return None
    return None

def _parse_timestamp(ts: str):
    if not ts: return None
    try:
        if "+" in ts and ts.endswith("0000"): ts = ts[:-5]
        return datetime.fromisoformat(ts)
    except: return None

# --- LOGICA DI AGGREGAZIONE ---

def _aggregate_for_timeline(events):
    aggregated = []
    current_group = None
    
    # Protezione: se eventi non è un iterabile, usciamo subito
    if not events or not isinstance(events, list):
        return []

    for ev in events:
        # Protezione: garantiamo che ev sia un dizionario prima di ogni chiamata .get()
        if not isinstance(ev, dict):
            continue
            
        proto = str(ev.get('event_type', 'flow')).upper()
        
        # Estrazione sicura delle info specifiche per protocollo
        info = ""
        if proto == "DNS":
            # Accesso annidato sicuro
            dns_data = ev.get('dns')
            if isinstance(dns_data, dict):
                info = dns_data.get('rrname', '') or ""
        elif proto == "TLS":
            # Accesso annidato sicuro
            tls_data = ev.get('tls')
            if isinstance(tls_data, dict):
                info = tls_data.get('sni', '') or ""

        dest = ev.get('dest_ip', '??')
        
        # Estrazione firma: fallback su alert se signature principale manca
        alert_data = ev.get("alert")
        sig = ev.get("signature") or (alert_data.get("signature") if isinstance(alert_data, dict) else "") or "Unknown"

        # Costruzione chiave di raggruppamento (garantiamo stringhe)
        group_key = f"{proto}-{dest}-{str(info)}-{str(sig)}"

        if current_group and current_group.get('key') == group_key:
            current_group['count'] += 1
        else:
            if current_group:
                aggregated.append(current_group)
            current_group = {
                'key': group_key,
                'proto': proto,
                'dest': dest,
                'info': info,
                'sig': sig,
                'ts': ev.get("timestamp", "00:00:00"),
                'count': 1
            }
            
    if current_group:
        aggregated.append(current_group)
        
    return aggregated

# --- FILTRAGGIO ---

def _filter_events(events, target_ip, sig_key, tw, sev, proto, cls):
    f = events
    if tw:
        parsed_times = [(_parse_timestamp(e.get("timestamp", "") or e.get("@timestamp", "")), e) for e in f]
        valid_times = [(t, e) for t, e in parsed_times if t]
        if valid_times:
            now = max(t for t, e in valid_times)
            cutoff = now - tw
            f = [e for t, e in valid_times if t >= cutoff]

    processed_f = []
    for e in f:
        if sev:
            s = sev.lower()
            wanted = {0, 1} if s == "high" else ({2} if s == "medium" else ({3} if s in ("low", "info") else set()))
            e_sev = e.get("alert", {}).get("severity") if isinstance(e.get("alert"), dict) else None
            if (e_sev in wanted) or (e_sev is None and s == "info"):
                processed_f.append(e)
        else: processed_f.append(e)
    f = processed_f

    if sig_key:
        key = sig_key.lower()
        f = [e for e in f if key in str(e.get("signature", "")).lower()]

    if proto:
        p = proto.lower()
        f = [e for e in f if p in str(e.get("app_proto", "")).lower() or p in str(e.get("event_type", "")).lower()]
    return f

def _build_mitre_summary(events):
    buckets = {}
    for e in events:
        sig = str(e.get("signature", "") or "")
        for pattern, mapping in MITRE_MAP.items():
            if pattern.lower() in sig.lower():
                buckets.setdefault(mapping, 0); buckets[mapping] += 1
    if not buckets: return "🧩 *MITRE*: Nessun match."
    lines = ["\n🧩 *MITRE Mapping*:"]
    for (tactic, technique, desc), count in buckets.items():
        lines.append(f"- `{tactic}`/`{technique}` ({desc}): {count} eventi")
    return "\n".join(lines)

def _get_ai_narrative(agg_data, target_ip):
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key: return "Analisi Kill Chain non disponibile (API Key mancante)."
    
    url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
    summary = [f"{g['proto']} to {g['dest']} ({g['count']} times)" for g in agg_data[:10]]
    prompt = f"Analyze these logs for host {target_ip} and explain the Cyber Kill Chain stage in 2 lines: {summary}"
    
    try:
        r = requests.post(f"{url}?key={api_key}", json={"contents": [{"parts": [{"text": prompt}]}]}, timeout=5)
        return r.json()['candidates'][0]['content']['parts'][0]['text'].strip()
    except: return "Impossibile generare la narrativa AI al momento."

# --- HANDLER PRINCIPALE ---

def timeline_handler(parts):
    try:
        if not parts: return "Comando non valido."
        args = parts[1:]
        target_ip = next((t for t in args if _is_ip(t)), None)

        raw_events = load_events(ip_filter=target_ip, include_flows=True) or []
        if not raw_events: return f"Nessun evento trovato per `{target_ip or 'il filtro'}`."
        raw_events = sorted(raw_events, key=lambda e: str(e.get("timestamp", "")), reverse=True)

        sig_key, sev, tw, proto = None, None, None, None
        w_story, w_corr, w_compact, w_mitre, w_profile, w_smart, w_pivot = False, False, False, False, False, False, False

        i = 0
        while i < len(args):
            t = args[i]; l = t.lower()
            if _is_ip(t): pass
            elif l == "story": w_story = True
            elif l == "compact": w_compact = True
            elif l == "mitre": w_mitre = True
            elif l == "profile": w_profile = True
            elif l == "correlate": w_corr = True
            elif l == "smart": w_smart = True
            elif l == "pivot": w_pivot = True
            elif l == "severity" and i+1 < len(args):
                sev = args[i+1]; i+=1
            elif l == "last" and i+1 < len(args):
                tw = _parse_time_window(args[i+1]); i+=1
            elif l == "proto" and i+1 < len(args):
                proto = args[i+1]; i+=1
            elif sig_key is None and not _is_ip(t) and l not in ["story", "compact", "mitre", "profile", "severity", "last", "proto", "correlate", "smart"]:
                sig_key = t.replace("_", " ")
            i += 1

        if w_corr: return build_timeline_correlate(target_ip)

        filtered = _filter_events(raw_events, target_ip, sig_key, tw, sev, proto, None)
        if not filtered: return "Nessun evento dopo il filtraggio."

        if w_profile:
            from modules.actor import ActorProfiler
            p = ActorProfiler()
            return p.format_telegram_report(p.generate_dynamic_profile(target_ip, filtered), target_ip)

        if w_smart:
            agg = _aggregate_for_timeline(filtered[:100])
            narrative = _get_ai_narrative(agg, target_ip)
            lines = [f"🕒 **SMART TIMELINE: {target_ip}**", "---"]
            for g in agg[:12]:
                if not isinstance(g, dict): continue
                g_ts = g.get('ts', '')
                ts = g_ts.split('T')[-1][:8] if 'T' in g_ts else "00:00:00"
                icon = "🔴" if g.get('sig') else ("🟦" if g.get('proto') == "DNS" else "🟪")
                proto_str = str(g.get('proto', 'UNK'))
                count_val = g.get('count', 0)
                dest_str = str(g.get('dest', 'external'))
                info_val = str(g.get('info', ''))
                info_str = f" | _{info_val}_" if info_val and info_val != "None" else ""
                lines.append(f"`{ts}` {icon} **{proto_str}** ({count_val} ev)\n└─ `{dest_str}`{info_str}")
            lines.append("\n🧠 **KILL CHAIN ANALYSIS**")
            lines.append(f"_{narrative}_")
            return "\n".join(lines)

        if w_compact:
            lines = ["📊 **Timeline Compatta**", "---"]
            for e in filtered[:25]:
                if not isinstance(e, dict): continue
                ts = e.get("timestamp", "").split("T")[-1][:8]
                sig = str(e.get('signature', 'Unknown'))
                lines.append(f"`{ts}` | `{e.get('src_ip','??')}` ➡️ `{e.get('dest_ip','??')}` | *{sig[:45]}*")
            return "\n".join(lines)

        if w_pivot:
            lines = [f"🔄 **Pivoting Operativo: {target_ip}**", "---"]
            pivots = set()
            for e in filtered:
                if not isinstance(e, dict): continue
                src = e.get('src_ip')
                dst = e.get('dest_ip')
                if src and dst:
                    peer = dst if src == target_ip else src
                    if peer != target_ip:
                        pivots.add(peer)
            
            if pivots:
                lines.append(f"Trovati **{len(pivots)}** nodi pivot correlati:")
                for p in list(pivots)[:15]:
                    lines.append(f"• `{p}`")
            else:
                lines.append("Nessun nodo pivot esterno rilevato nei log filtrati.")
            return "\n".join(lines)

        if w_story:
            return "\n".join(build_story({"is_internal": _is_private(target_ip), "target": target_ip}, filtered[:25]))

        out = build_timeline_ascii(filtered[:20])
        if w_mitre: out += "\n" + _build_mitre_summary(filtered)
        return out

    except Exception as e:
        return f"❌ Errore critico nel modulo timeline: {str(e)}"
