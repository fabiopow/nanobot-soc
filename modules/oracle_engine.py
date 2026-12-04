import logging
import socket
from collections import Counter
from modules.intelligence import load_events
from modules.hunt.radar_engine import get_radar_intelligence
from modules.naming_engine import get_asset_info, get_behavioral_profile
from modules.history_engine import update_host_history, get_host_baseline
from modules.profile import calculate_dns_anomaly
from modules.process_mapper import ProcessMapper
from modules.net_utils import is_internal_ip, is_private_ip
p_mapper = ProcessMapper(cache_ttl=30)
from modules.intelligence_v2 import IntelligenceV2
import modules.net_utils as net_utils
from modules import narrative_engine as narrator
intel_v2 = IntelligenceV2()
asn_cache = {}

def resolve_ip_name(ip):
    """Risoluzione DNS con timeout per WAN IP."""
    if not ip or is_internal_ip(ip):
        return None
    try:
        socket.setdefaulttimeout(1.2)
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except:
        return None

def get_oracle_vision(target_ip=None):
    """
    [V9.5.0] SENTENZA DELL'ORACOLO - Persona & Protocol-Aware Edition.
    """
    try:
        events = load_events(minutes=180, include_flows=True)
        if not events:
            return "🌑 *L'Oracolo non riceve segnali dal piano materiale (Log vuoti).*"
        radar_data = get_radar_intelligence(events)
        beacons = radar_data.get('beacons', [])
        if target_ip:
            ip = target_ip
        elif beacons:
            ip = beacons[0]['ip']
        else:
            active_ips = [e.get('src_ip') for e in events if e.get('src_ip') and (not str(e.get('src_ip')).startswith(('127.', '0.', '::1')))]
            if not active_ips:
                return '🌑 *Nessuna entità attiva rilevata nei flussi.*'
            ip = max(set(active_ips), key=active_ips.count)
        lines = []
        dns_domains = []
        names_to_scan = set()
        high_entropy_domains = []
        high_entropy_files = 0
        dns_count = 0
        tls_count = 0
        self_traffic_count = 0
        internal_events = 0
        external_events = 0
        unique_internal_ips = set()
        destinations = []
        protocols = Counter()
        has_docker_chatter = False
        tags_list = []
        weighted_score = 0
        status_label = 'NOMINALE'
        dns_ratio = 0
        avg_entropy = 0
        internal_pct = 0
        total_entropy = 0.0
        ip_events = [e for e in events if e.get('src_ip') == ip or e.get('dest_ip') == ip]
        for e in ip_events:
            etype = e.get('event_type')
            app_proto = e.get('app_proto')
            src = e.get('src_ip')
            dst = e.get('dest_ip') if src == ip else src
            if src == ip:
                e['local_port'] = e.get('src_port')
            else:
                e['local_port'] = e.get('dest_port')
            qname = (e.get('dns', {}).get('rrname') if isinstance(e.get('dns'), dict) else None) or e.get('dns_query')
            if qname:
                qname_str = str(qname).lower()
                dns_domains.append(qname_str)
                names_to_scan.add(qname_str)
                dns_count += 1
                ent = intel_v2.calculate_shannon_entropy(qname_str)
                total_entropy += ent
                if ent > 4.6:
                    high_entropy_domains.append((qname_str, ent))
            if etype == 'tls' or app_proto == 'tls':
                tls_count += 1
                sni = e.get('tls', {}).get('sni')
                if sni:
                    names_to_scan.add(str(sni))
            protocols[etype or app_proto or 'other'] += 1
            payload = str(e.get('payload', ''))[:500]
            if app_proto == 'docker' or 'docker' in payload:
                has_docker_chatter = True
            f_entropy = e.get('fileinfo', {}).get('entropy', 0)
            if f_entropy > 6.5:
                high_entropy_files += 1
            if dst:
                dst_str = str(dst)
                if dst_str == ip or dst_str in ['127.0.0.1', '::1', '0.0.0.0']:
                    self_traffic_count += 1
                elif is_internal_ip(dst_str):
                    internal_events += 1
                    unique_internal_ips.add(dst_str)
                    destinations.append(f'🏠 LAN ({dst_str})')
                else:
                    external_events += 1
                    destinations.append(dst_str)
        total_ev = len(ip_events)
        if total_ev == 0:
            return ('Nessun evento trovato per questo host.', 0)
        dns_ratio = round(dns_count / max(dns_count + tls_count, 1), 2)
        dom_counts = Counter(dns_domains)
        avg_entropy = round(total_entropy / max(dns_count, 1), 2) if dns_count > 0 else 0
        try:
            p_ratio, p_status, p_reasons = calculate_dns_anomaly(ip_events)
            lines.append('\n🧠 **DNS INTELLIGENCE (v4.6 - Full Disclosure)**')
            if dns_count == 0:
                if 'STEALTH' in p_status:
                    lines.append(f'🧬 **Persona Alert**: {p_status}')
                    lines.append('📊 Query Totali: `0` | Persona Verdict: `🚨 STEALTH_C2`')
                else:
                    lines.append('📭 Nessuna attività DNS rilevata.')
            else:
                lines.append(f'📊 Query Totali: `{dns_count}` | Uniche: `{len(dom_counts)}` | Ratio: `{dns_ratio}`')
                lines.append('\n🌐 **Top Domains (Risk-Aware)**')
                top10 = dom_counts.most_common(10)
                CDN_WHITELIST = ['google', 'gstatic', 'akamai', 'cloudflare', 'amazonaws', 'microsoft', 'apple']
                for dom, hits in top10:
                    verdict = '🟢 SAFE'
                    is_cdn = any((cdn in dom for cdn in CDN_WHITELIST))
                    if is_cdn:
                        verdict = '🟢 CDN'
                    entropy = intel_v2.calculate_shannon_entropy(dom)
                    if entropy > 4.8 and (not is_cdn):
                        verdict = '🟠 SUSPICIOUS'
                    display_dom = dom[:50] + '..' if len(dom) > 50 else dom
                    lines.append(f'• `{display_dom}` — {hits} hit · {verdict}')
            lines.append('\n🧬 **DNS Persona Verdict**')
            emoji = '🔴' if 'CRITICO' in p_status else '🟡' if 'SOSPETTO' in p_status else '🟢'
            details = f' `[{', '.join(p_reasons)}]`' if p_reasons else ' `[NORMAL-BEHAVIOR]`'
            lines.append(f'{emoji} Verdict: **{p_status}**{details}')
            if p_reasons:
                tags_list.extend([f'DNS-{r}' for r in p_reasons])
            if 'CRITICO' in p_status:
                weighted_score = max(weighted_score, 85)
                status_label = 'CRITICO'
        except Exception as dns_err:
            lines.append(f'⚠️ DNS Intelligence Error: {dns_err}')
        lines.append('\n🚨 **TRIAGE:**')
        alerts = [d for d in [radar_data.get('beacons'), radar_data.get('newborn_domains'), radar_data.get('role_anomalies')] if d]
        if alerts:
            if radar_data.get('beacons'):
                lines.append(f'• 🔴 Beaconing Rilevato: {len(radar_data['beacons'])} pattern C2')
            if radar_data.get('newborn_domains'):
                lines.append(f'• 🟠 Domini sospetti: {len(radar_data['newborn_domains'])} nuovi domini')
            if radar_data.get('role_anomalies'):
                lines.append(f'• ⚠️ Anomalie di Ruolo: {len(radar_data['role_anomalies'])} variazioni')
        else:
            lines.append('• 🟢 Perimetro integro (Nessun beacon o anomalia di ruolo rilevata).')
        weighted_score = 0
        asset_info = get_asset_info(ip)
        if asset_info and (not asset_info.get('agent_id')):
            id_map = {'192.168.1.155': '001', '192.168.1.195': '003', '192.168.1.54': '004'}
            asset_info['agent_id'] = id_map.get(ip)
        status_label = 'NOMINALE'
        if destinations:
            dest_counts = Counter(destinations)
            top_dest = dest_counts.most_common(15)
            lines.append('\n🎯 **Target Tracking & Process Correlation:**')
            agent_id = asset_info.get('agent_id') if asset_info else None
            for t_ip, count in top_dest:
                try:
                    clean_ip = str(t_ip).split('(')[-1].replace(')', '').strip() if '(' in str(t_ip) else str(t_ip)
                    if is_internal_ip(clean_ip):
                        asset_peer = get_asset_info(clean_ip)
                        label = f'🏠 {asset_peer.get('name', 'Unknown Host')}'
                    else:
                        info = net_utils.get_asn_info(clean_ip)
                        org = info.get('org', 'Unknown Org')[:20] if info.get('org') else 'Unknown Org'
                        label = f'{clean_ip} [{org}]'
                    process_label = ''
                    if agent_id and agent_id != '000':
                        last_ev = next((ev for ev in reversed(ip_events) if ev.get('dest_ip') == clean_ip or ev.get('src_ip') == clean_ip), None)
                        if last_ev and last_ev.get('local_port'):
                            p_info = p_mapper.get_process_for_connection(agent_id, last_ev['local_port'], protocol=last_ev.get('proto', 'TCP').lower())
                            if p_info:
                                p_name = p_info.get('name')
                                if p_name and str(p_name) != 'None':
                                    process_label = f' [🛠️ `{p_name}`]'
                    lines.append(f'    👉 `{label}` ({count} hit){process_label}')
                except Exception:
                    continue
        deltas = get_host_baseline(ip) or {}
        human_behavior = 'Attività di rete coerente con il profilo rilevato.'
        is_reputable_traffic = True
        unique_internal_count = len(unique_internal_ips)
        internal_pct = round(internal_events / max(internal_events + external_events, 1) * 100, 1)
        is_private_host = is_internal_ip(ip)
        if not is_private_host and internal_pct == 100 and (external_events == 0):
            tags_list.append('SCANNER')
            tags_list.append('EXTERNAL-ONLY')
            human_behavior = "L'host appare come sorgente esterna che interagisce esclusivamente con la tua LAN: pattern compatibile con attività di scanning o probing mirato."
            lines.append('\n🟡 **Pattern Rilevato:** IP pubblico che comunica solo con la tua LAN (possibile scanner esterno).')
        if unique_internal_count > 1:
            lines.append(f'\n⚠️ **Sospetto Movimento Laterale:** Rilevati {unique_internal_count} peer interni unici.')
        metrics_summary = {'dns_ratio': dns_ratio, 'avg_e': avg_entropy, 'weighted_score': weighted_score, 'internal_pct': internal_pct, 'dns_count': dns_count, 'tls_count': tls_count}
        if dns_count > 0:
            lines.append(f'\n📊 **DNS Ratio Insight:** `{dns_ratio}` (soglia 0.40 per sospetto tunneling).')
        dns_delta_val = deltas.get('dns_delta', 0) if isinstance(deltas, dict) else 0
        is_behavior_shift = dns_delta_val > 200 and dns_count > 50
        unique_tags = get_behavioral_profile(ip, metrics_summary, tags_list)
        if is_behavior_shift and 'BEHAVIOR-SHIFT' not in unique_tags:
            unique_tags.append('BEHAVIOR-SHIFT')
        if has_docker_chatter:
            unique_tags.append('DOCKER-NODE')
        if unique_tags:
            lines.append(f'\n🧬 **Tags:** `{', '.join(unique_tags)}`')
        profezia = narrator.get_coherent_prophecy(weighted_score, status_label, is_behavior_shift)
        if 'STEALTH' in p_status:
            profezia = f'Il silenzio del DNS cela un canale nascosto. {profezia}'
        elif 'CRITICO' in p_status:
            profezia = f'Le ombre si muovono nel protocollo DNS. {profezia}'
        otx_intel = ''
        try:
            from modules.intel_otx import OTXClient
            if not is_internal_ip(ip):
                otx_client = OTXClient()
                otx_data = otx_client.lookup_ioc(ip)
                if isinstance(otx_data, dict) and otx_data.get('pulse_count', 0) > 0:
                    p_count = otx_data['pulse_count']
                    p_names = [p.get('name') for p in otx_data.get('pulses', [])[:2] if p.get('name')]
                    p_str = ', '.join(p_names)
                    otx_intel = f' | 👽 OTX: `{p_count}` Pulse ({p_str})'
        except Exception as e:
            logging.debug(f'[Oracle OTX] Skipped: {e}')
        lines.append(f'\n📊 **Confidence:** `{(95 if not p_reasons else 75)}%`{otx_intel} | 📜 *Profezia: {profezia}*')
        update_host_history(ip, metrics_summary)
        return '\n'.join(lines)
    except Exception as e:
        import traceback
        logging.error(f'Oracle Fatal Error per IP {ip}: {traceback.format_exc()}')
        return f"🤐 *L'Oracolo ha smarrito la traccia:* `{str(e)}`"