import math
import json
from collections import Counter
from datetime import datetime
# Importiamo la funzione bridge che abbiamo verificato essere presente
from modules.geoip import geoip_lookup as lookup_country
from modules.asn import asn_lookup

class AnomalyEngine:
    CRITICAL_PORTS = {
        21: "FTP (Plaintext)", 22: "SSH (Brute Force)", 23: "Telnet",
        135: "RPC", 139: "NetBIOS", 445: "SMB (Ransomware)",
        3389: "RDP (Remote Access)", 5900: "VNC"
    }

    def __init__(self, logs, target_ip):
        self.logs = logs
        self.target_ip = target_ip
        self.anomalies = []
        self.stats = {
            'app_protocols': Counter(),
            'destinations': Counter(),
            'countries': Counter(),
            'infrastructures': Counter(),
            'top_orgs': Counter(),
            'ports': set(),
            'critical_detections': [],
            'total_events': len(logs),
            'dns_count': 0,
            'tls_count': 0,
            'first_seen': None,
            'last_seen': None
        }

    def _parse_time(self, ts_str):
        try: return datetime.fromisoformat(ts_str.split('.')[0].replace('Z', ''))
        except: return None

    def run_all_checks(self):
        if not self.logs: return []
        timestamps = []
        dst_port_map = {}

        for log in self.logs:
            app_proto = log.get('app_proto', 'failed')
            if app_proto != 'failed':
                self.stats['app_protocols'][app_proto] += 1
                if app_proto == 'dns': self.stats['dns_count'] += 1
                if app_proto == 'tls': self.stats['tls_count'] += 1

            dest = log.get('dest_ip')
            port = log.get('dest_port')

            if dest and not dest.startswith(('192.168.', '10.', '172.16.', '224.', '239.')):
                self.stats['destinations'][dest] += 1
                if port:
                    self.stats['ports'].add(port)
                    if dest not in dst_port_map: dst_port_map[dest] = set()
                    dst_port_map[dest].add(port)
                    if port in self.CRITICAL_PORTS:
                        det = f"{port} ({self.CRITICAL_PORTS[port]}) -> {dest}"
                        if det not in self.stats['critical_detections']:
                            self.stats['critical_detections'].append(det)

            ts = self._parse_time(log.get('@timestamp') or log.get('timestamp'))
            if ts:
                timestamps.append(ts.timestamp())
                if not self.stats['first_seen'] or ts < self.stats['first_seen']: self.stats['first_seen'] = ts
                if not self.stats['last_seen'] or ts > self.stats['last_seen']: self.stats['last_seen'] = ts

        # --- FIX: ANALISI OSINT SICURA ---
        top_destinations = [ip for ip, count in self.stats['destinations'].most_common(5)]
        for ip in top_destinations:
            # Chiamata al bridge geoip
            geo_res = lookup_country(ip)
            
            # Gestione sicura del tipo restituito (Stringa o Dict)
            # Se è un dict, prendiamo il codice o il nome del paese
            if isinstance(geo_res, dict):
                country_label = geo_res.get('code') or geo_res.get('country') or "UNKNOWN"
            else:
                country_label = geo_res or "UNKNOWN"
            
            # Ora country_label è sicuramente una stringa (hashable!)
            self.stats['countries'][country_label] += 1

            asn_data = asn_lookup(ip)
            if asn_data:
                infra = asn_data.get('infrastructure', 'UNKNOWN')
                self.stats['infrastructures'][infra] += 1
                self.stats['top_orgs'][asn_data.get('org', 'Unknown')] += 1

        self._check_protocol_imbalance()
        self._check_beaconing(timestamps)
        self._check_port_scan(dst_port_map)
        self._check_critical_ports()
        return self.anomalies

    def set_geo_context(self, context):
        """Metodo opzionale per arricchimento esterno"""
        if context:
            # Assicuriamoci che sia una stringa
            label = str(context) if not isinstance(context, dict) else str(context.get('country', 'Unknown'))
            self.stats['countries'][label] += 1

    def _check_protocol_imbalance(self):
        dns = self.stats['dns_count']
        tls = self.stats['tls_count']
        if dns > 100 and (tls == 0 or dns > (tls * 10)):
            self._add_anomaly("Sospetto DNS Tunneling", "High", f"Volume DNS anomalo: {dns} query vs {tls} sessioni TLS.")

    def _check_critical_ports(self):
        if self.stats['critical_detections']:
            details = " | ".join(self.stats['critical_detections'][:2])
            self._add_anomaly("Esposizione Porte Critiche", "High", f"Target: {details}")

    def _add_anomaly(self, a_type, severity, details):
        if not any(a['type'] == a_type for a in self.anomalies):
            self.anomalies.append({'type': a_type, 'severity': severity, 'details': details})

    def _check_beaconing(self, ts_list):
        if len(ts_list) < 30: return
        ts_list.sort()
        intervals = [ts_list[i] - ts_list[i-1] for i in range(1, len(ts_list))]
        avg = sum(intervals) / len(intervals)
        if avg < 1: return
        variance = sum((x - avg) ** 2 for x in intervals) / len(intervals)
        if math.sqrt(variance) < (avg * 0.10):
            self._add_anomaly("Pattern C2 Beaconing", "High", f"Battito regolare rilevato ogni {avg:.1f}s.")

    def _check_port_scan(self, port_map):
        for ip, ports in port_map.items():
            if len(ports) > 15:
                self._add_anomaly("Reconnaissance Interna", "Medium", f"Scansione verso {ip} ({len(ports)} porte).")

    def get_narrative(self):
        duration = "N/A"
        if self.stats['first_seen'] and self.stats['last_seen']:
            diff = self.stats['last_seen'] - self.stats['first_seen']
            duration = f"{int(diff.total_seconds() / 60)} min"

        p_list = sorted(list(self.stats['ports']))
        p_str = ", ".join(map(str, p_list[:8]))

        top_geo = ", ".join([str(k) for k, v in self.stats['countries'].most_common(2)])
        top_infra = ", ".join([str(k) for k, v in self.stats['infrastructures'].most_common(2)])

        report = [
            f"🛡️ <b>BEHAVIORAL REPORT: {self.target_ip}</b>",
            f"⏱ <i>Finestra: {duration} ({self.stats['total_events']} eventi)</i>",
            f"├ 🌏 Geo: <code>{top_geo if top_geo else 'Local Only'}</code>",
            f"├ 🏗️ Infra: <code>{top_infra if top_infra else 'Private Net'}</code>",
            f"└ 🏢 Porte: <code>{len(p_list)} [{p_str}]</code>",
            "---"
        ]

        if not self.anomalies:
            report.append("✅ <b>VALUTAZIONE: NOMINALE</b>")
            report.append("📝 <i>Comportamento coerente con baseline aziendale. Traffico standard.</i>")
        else:
            threat_score = sum(20 for a in self.anomalies if a['severity'] == "High")
            status = "🔴 CRITICO" if threat_score >= 40 else "🟡 SOSPETTO"
            report.append(f"⚠️ <b>VALUTAZIONE: {status}</b>")
            for a in self.anomalies:
                icon = "🔴" if a['severity'] == "High" else "🟡"
                report.append(f"{icon} <b>{a['type']}</b>: <i>{a['details']}</i>")

        report.append("\n🔍 <b>PROSSIMI PASSI:</b>")
        report.append(f"• Identità Attore: <code>/actor {self.target_ip}</code>")
        report.append(f"• Analisi Payload: <code>/pcapmini {self.target_ip}</code>")

        return "\n".join(report)
