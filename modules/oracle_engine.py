import logging
import random
import socket
import ipaddress
import datetime
import dateutil.parser as dp
from collections import Counter

# --- MODULI INTERNI CORE ---
from modules.intelligence import load_events, _asn_cached
from modules.hunt.radar_engine import get_radar_intelligence
from modules.risk_score import calculate_risk
from modules.naming_engine import get_asset_info, get_behavioral_profile
from modules.history_engine import update_host_history, get_host_baseline
from modules.profile import _get_all_metrics, calculate_dns_anomaly
from modules.dns_tunnel_detector import dns_tunnel_score
from modules.process_mapper import ProcessMapper
p_mapper = ProcessMapper(cache_ttl=30)

# --- MODULI INTELLIGENCE V2 (Shannon Entropy & DGA) ---
from modules.intelligence_v2 import IntelligenceV2, calculate_shannon_entropy

# --- MODULI NETWORK & TUNNELING ---
import modules.net_utils as net_utils
from modules.dns_tunnel_detector import dns_tunnel_score

# --- NARRATIVE ENGINE ---
from modules import narrative_engine as narrator

# --- INIZIALIZZAZIONE ---
intel_v2 = IntelligenceV2()
asn_cache = {}

def is_internal_ip(ip_str):
    """Verifica centralizzata delegata a net_utils per IP privati/loopback."""
    return net_utils.is_internal_traffic(ip_str)

def resolve_ip_name(ip):
    """Risoluzione DNS con timeout per WAN IP."""
    if not ip or is_internal_ip(ip):
        return None
    try:
        socket.setdefaulttimeout(1.2)  # leggermente più alto per ridurre Unknown Org
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except:
        return None


def get_oracle_vision(target_ip=None):
    """
    [V9.5.0] SENTENZA DELL'ORACOLO - Persona & Protocol-Aware Edition.
    """
    try:
        # 1. CARICAMENTO DATI
        events = load_events(minutes=180, include_flows=True)
        if not events:
            return "🌑 *L'Oracolo non riceve segnali dal piano materiale (Log vuoti).*"

        radar_data = get_radar_intelligence(events)
        beacons = radar_data.get('beacons', [])

        # --- SELEZIONE TARGET ---
        if target_ip:
            ip = target_ip
        elif beacons:
            ip = beacons[0]['ip']
        else:
            active_ips = [
                e.get('src_ip')
                for e in events
                if e.get('src_ip') and not str(e.get('src_ip')).startswith(('127.', '0.', '::1'))
            ]
            if not active_ips:
                return "🌑 *Nessuna entità attiva rilevata nei flussi.*"
            ip = max(set(active_ips), key=active_ips.count)

        # --- [INIZIALIZZAZIONE VARIABILI - PROTEZIONE TOTALE] ---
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

        # Variabili per lo scoring e narrative (evita NameError alla fine)
        weighted_score = 0
        status_label = "NOMINALE"
        dns_ratio = 0
        avg_entropy = 0
        internal_pct = 0
        total_entropy = 0.0

        # Filtro eventi per l'IP target
        ip_events = [e for e in events if e.get('src_ip') == ip or e.get('dest_ip') == ip]

        # --- [START UNIFIED ANALYSIS LOOP v4.0] ---
        for e in ip_events:
            etype = e.get('event_type')
            app_proto = e.get('app_proto')
            src = e.get('src_ip')
            dst = e.get('dest_ip') if src == ip else src

            # A. Arricchimento Porte (per Process Mapping locale)
            if src == ip:
                e['local_port'] = e.get('src_port')
            else:
                e['local_port'] = e.get('dest_port')

            # B. Analisi DNS & Entropy
            qname = (
                e.get("dns", {}).get("rrname")
                if isinstance(e.get("dns"), dict)
                else None
            ) or e.get("dns_query")
            if qname:
                qname_str = str(qname).lower()
                dns_domains.append(qname_str)
                names_to_scan.add(qname_str)
                dns_count += 1
                ent = intel_v2.calculate_shannon_entropy(qname_str)
                total_entropy += ent
                if ent > 4.6:
                    high_entropy_domains.append((qname_str, ent))

            # C. Analisi TLS & Protocolli
            if etype == "tls" or app_proto == "tls":
                tls_count += 1
                sni = e.get('tls', {}).get('sni')
                if sni:
                    names_to_scan.add(str(sni))

            protocols[etype or app_proto or "other"] += 1

            # D. Docker & Payload Detection (payload-safe)
            payload = str(e.get('payload', ''))[:500]
            if app_proto == "docker" or "docker" in payload:
                has_docker_chatter = True

            # E. File Entropy
            f_entropy = e.get('fileinfo', {}).get('entropy', 0)
            if f_entropy > 6.5:
                high_entropy_files += 1

            # F. Destination Tracking (LAN vs WAN)
            if dst:
                dst_str = str(dst)
                if dst_str == ip or dst_str in ["127.0.0.1", "::1", "0.0.0.0"]:
                    self_traffic_count += 1
                elif is_internal_ip(dst_str):
                    internal_events += 1
                    unique_internal_ips.add(dst_str)
                    destinations.append(f"🏠 LAN ({dst_str})")
                else:
                    external_events += 1
                    destinations.append(dst_str)

        # --- [CALCOLO METRICHE POST-LOOP] ---
        total_ev = len(ip_events)
        if total_ev == 0:
            return "Nessun evento trovato per questo host.", 0

        # Rapporto DNS/TLS (evita divisione per zero)
        dns_ratio = round(dns_count / max(dns_count + tls_count, 1), 2)
        dom_counts = Counter(dns_domains)
        avg_entropy = round(total_entropy / max(dns_count, 1), 2) if dns_count > 0 else 0

        # --- [DNS INTELLIGENCE PANEL v14.5 - PERSONA ALIGNED] ---
        try:
            # Esecuzione del nuovo motore DNS Persona v10.1
            p_ratio, p_status, p_reasons = calculate_dns_anomaly(ip_events)

            lines.append("\n🧠 **DNS INTELLIGENCE (v4.6 - Full Disclosure)**")

            # Caso: Nessuna query DNS → possibile Stealth C2
            if dns_count == 0:
                if "STEALTH" in p_status:
                    lines.append(f"🧬 **Persona Alert**: {p_status}")
                    lines.append("📊 Query Totali: `0` | Persona Verdict: `🚨 STEALTH_C2`")
                else:
                    lines.append("📭 Nessuna attività DNS rilevata.")
            else:
                # Caso: DNS presenti → mostra statistiche
                lines.append(
                    f"📊 Query Totali: `{dns_count}` | Uniche: `{len(dom_counts)}` | Ratio: `{dns_ratio}`"
                )

                # Top Domains (Risk-Aware)
                lines.append("\n🌐 **Top Domains (Risk-Aware)**")
                top10 = dom_counts.most_common(10)
                CDN_WHITELIST = [
                    "google",
                    "gstatic",
                    "akamai",
                    "cloudflare",
                    "amazonaws",
                    "microsoft",
                    "apple",
                ]

                for dom, hits in top10:
                    verdict = "🟢 SAFE"
                    is_cdn = any(cdn in dom for cdn in CDN_WHITELIST)
                    if is_cdn:
                        verdict = "🟢 CDN"

                    entropy = intel_v2.calculate_shannon_entropy(dom)
                    if entropy > 4.8 and not is_cdn:
                        verdict = "🟠 SUSPICIOUS"

                    display_dom = (dom[:50] + "..") if len(dom) > 50 else dom
                    lines.append(f"• `{display_dom}` — {hits} hit · {verdict}")

            # --- [DNS Persona Verdict v4.6] ---
            lines.append("\n🧬 **DNS Persona Verdict**")
            emoji = "🔴" if "CRITICO" in p_status else "🟡" if "SOSPETTO" in p_status else "🟢"
            
            # Formattazione dei tag tecnici (es: [HIGH-ENTROPY, ENCODED-PAYLOADS])
            # Usiamo un fallback chiaro se non ci sono motivi specifici
            details = f" `[{', '.join(p_reasons)}]`" if p_reasons else " `[NORMAL-BEHAVIOR]`"
            
            # Riga del verdetto arricchita: ora i dettagli appariranno subito dopo lo status
            lines.append(f"{emoji} Verdict: **{p_status}**{details}")

            # Aggiunta tag SOC globali per coerenza con il resto del sistema
            if p_reasons:
                tags_list.extend([f"DNS-{r}" for r in p_reasons])

            # Overrule del punteggio dell’Oracolo: se DNS Persona è critico, l'host DEVE essere critico
            if "CRITICO" in p_status:
                weighted_score = max(weighted_score, 85)
                status_label = "CRITICO"

        except Exception as dns_err:
            lines.append(f"⚠️ DNS Intelligence Error: {dns_err}")

        # --- [TRIAGE SESSION - DYNAMIC HEARTBEAT] ---
        # Questo blocco deve essere allineato con il "try" iniziale (colonna 8)
        lines.append("\n🚨 **TRIAGE:**")
        
        alerts = [
            d for d in [
                radar_data.get('beacons'), 
                radar_data.get('newborn_domains'), 
                radar_data.get('role_anomalies')
            ] if d
        ]
        
        if alerts:
            if radar_data.get('beacons'):
                lines.append(f"• 🔴 Beaconing Rilevato: {len(radar_data['beacons'])} pattern C2")
            if radar_data.get('newborn_domains'):
                lines.append(f"• 🟠 Domini sospetti: {len(radar_data['newborn_domains'])} nuovi domini")
            if radar_data.get('role_anomalies'):
                lines.append(f"• ⚠️ Anomalie di Ruolo: {len(radar_data['role_anomalies'])} variazioni")
        else:
            lines.append("• 🟢 Perimetro integro (Nessun beacon o anomalia di ruolo rilevata).")

        # --- [RISK ENGINE & REPUTATION] ---
        weighted_score = 0
        asset_info = get_asset_info(ip)

        # --- [V13.3 - AGENT ID RECOVERY] ---
        if asset_info and not asset_info.get('agent_id'):
            id_map = {
                "192.168.1.155": "001",
                "192.168.1.195": "003",
                "192.168.1.54":  "004"
            }
            asset_info['agent_id'] = id_map.get(ip)

        status_label = "NOMINALE"

        # --- [V13.2 - FIXED] TARGET TRACKING & PROCESS CORRELATION ---
        if destinations:
            dest_counts = Counter(destinations)
            top_dest = dest_counts.most_common(15)
            lines.append("\n🎯 **Target Tracking & Process Correlation:**")

            agent_id = asset_info.get('agent_id') if asset_info else None

            for t_ip, count in top_dest:
                try:
                    # 1. Pulizia IP
                    clean_ip = str(t_ip).split('(')[-1].replace(')', '').strip() if '(' in str(t_ip) else str(t_ip)

                    # 2. Label Interno vs Esterno
                    if is_internal_ip(clean_ip):
                        asset_peer = get_asset_info(clean_ip)
                        label = f"🏠 {asset_peer.get('name', 'Unknown Host')}"
                    else:
                        info = net_utils.get_asn_info(clean_ip)
                        org = info.get('org', 'Unknown Org')[:20] if info.get('org') else "Unknown Org"
                        label = f"{clean_ip} [{org}]"

                    # 3. Process Mapping (V13.3)
                    process_label = ""
                    if agent_id and agent_id != "000":
                        # Cerchiamo l'evento correlato per trovare la porta locale
                        last_ev = next(
                            (ev for ev in reversed(ip_events)
                             if ev.get('dest_ip') == clean_ip or ev.get('src_ip') == clean_ip),
                            None
                        )

                        if last_ev and last_ev.get('local_port'):
                            p_info = p_mapper.get_process_for_connection(
                                agent_id,
                                last_ev['local_port'],
                                protocol=last_ev.get('proto', 'TCP').lower()
                            )
                            if p_info:
                                p_name = p_info.get('name')
                                if p_name and str(p_name) != "None":
                                    process_label = f" [🛠️ `{p_name}`]"

                    # 4. Aggiunta riga finale (unica)
                    lines.append(f"    👉 `{label}` ({count} hit){process_label}")

                except Exception:
                    continue

        # --- LOGICA DI CHIUSURA (Blindata - V13.x) ---

        # 1. Recupero Baseline e inizializzazione variabili SOC
        deltas = get_host_baseline(ip) or {}
        human_behavior = "Attività di rete coerente con il profilo rilevato."
        is_reputable_traffic = True

        # 2. Calcolo i conteggi finali
        unique_internal_count = len(unique_internal_ips)
        internal_pct = round(
            (internal_events / max(internal_events + external_events, 1)) * 100, 1
        )

        # 3. Geo‑Awareness & External‑Scanner Logic
        is_private_host = is_internal_ip(ip)
        if (not is_private_host) and internal_pct == 100 and external_events == 0:
            tags_list.append("SCANNER")
            tags_list.append("EXTERNAL-ONLY")
            human_behavior = (
                "L'host appare come sorgente esterna che interagisce esclusivamente con la tua LAN: "
                "pattern compatibile con attività di scanning o probing mirato."
            )
            lines.append(
                "\n🟡 **Pattern Rilevato:** IP pubblico che comunica solo con la tua LAN (possibile scanner esterno)."
            )

        # 4. Alert Movimento Laterale
        if unique_internal_count > 1:
            lines.append(
                f"\n⚠️ **Sospetto Movimento Laterale:** Rilevati {unique_internal_count} peer interni unici."
            )

        # 5. Compilazione Metrics Summary per i moduli esterni
        metrics_summary = {
            'dns_ratio': dns_ratio,
            'avg_e': avg_entropy,
            'weighted_score': weighted_score,
            'internal_pct': internal_pct,
            'dns_count': dns_count,
            'tls_count': tls_count,
        }

        # 6. DNS Ratio Insight (Roadmap v13.0)
        if dns_count > 0:
            lines.append(
                f"\n📊 **DNS Ratio Insight:** `{dns_ratio}` (soglia 0.40 per sospetto tunneling)."
            )

        # 7. Calcolo Shift comportamentale
        dns_delta_val = deltas.get('dns_delta', 0) if isinstance(deltas, dict) else 0
        is_behavior_shift = (dns_delta_val > 200 and dns_count > 50)

        # 8. Generazione Tags e Profilazione
        unique_tags = get_behavioral_profile(ip, metrics_summary, tags_list)
        if is_behavior_shift and "BEHAVIOR-SHIFT" not in unique_tags:
            unique_tags.append("BEHAVIOR-SHIFT")
        if has_docker_chatter:
            unique_tags.append("DOCKER-NODE")

        if unique_tags:
            lines.append(f"\n🧬 **Tags:** `{', '.join(unique_tags)}`")

        # 9. Sentenza Finale
        profezia = narrator.get_coherent_prophecy(
            weighted_score, status_label, is_behavior_shift
        )

        # Iniezione finale del verdetto Persona nella Profezia se critico
        if "STEALTH" in p_status:
            profezia = f"Il silenzio del DNS cela un canale nascosto. {profezia}"
        elif "CRITICO" in p_status:
            profezia = f"Le ombre si muovono nel protocollo DNS. {profezia}"

        # --- ORACLE OTX INTELLIGENCE ENRICHMENT ---
        otx_intel = ""
        try:
            from modules.intel_otx import OTXClient
            if not is_internal_ip(ip):
                otx_client = OTXClient()
                otx_data = otx_client.lookup_ioc(ip)
                if isinstance(otx_data, dict) and otx_data.get("pulse_count", 0) > 0:
                    p_count = otx_data["pulse_count"]
                    p_names = [p.get("name") for p in otx_data.get("pulses", [])[:2] if p.get("name")]
                    p_str = ", ".join(p_names)
                    otx_intel = f" | 👽 OTX: `{p_count}` Pulse ({p_str})"
        except Exception as e:
            logging.debug(f"[Oracle OTX] Skipped: {e}")

        # Finalizzazione Report
        lines.append(
            f"\n📊 **Confidence:** `{95 if not p_reasons else 75}%`{otx_intel} | 📜 *Profezia: {profezia}*"
        )

        # 10. Chiusura e Storicizzazione
        update_host_history(ip, metrics_summary)
        return "\n".join(lines)

    except Exception as e:
        import traceback
        logging.error(f"Oracle Fatal Error per IP {ip}: {traceback.format_exc()}")
        return f"🤐 *L'Oracolo ha smarrito la traccia:* `{str(e)}`"
