"""
Intel Extended Module - Analisi CTI estesa con pivot
Combina GeoIP, ASN, OSINT, Suricata, Threat Intelligence e correlazioni
"""

def build_extended_intel(ip):
    """
    Genera un report CTI esteso con pivot su IP correlati e timeline approfondita
    """
    try:
        from modules.geoip import geoip_lookup
        from modules.asn_engine import lookup_asn
        from modules.intelligence import load_events
        from collections import Counter
        
        # 1. Dati base IP
        geo = geoip_lookup(ip) or {}
        asn_info = lookup_asn(ip) or "N/A"
        
        # 2. Eventi Suricata correlati
        all_events = load_events()
        ip_events = [e for e in all_events if e.get('src_ip') == ip or e.get('dest_ip') == ip]
        
        # 3. Pivot: IP correlati (stesso src/dest)
        correlated_ips = set()
        for e in ip_events:
            if e.get('src_ip') == ip:
                correlated_ips.add(e.get('dest_ip'))
            else:
                correlated_ips.add(e.get('src_ip'))
        correlated_ips.discard(ip)
        correlated_ips = [c for c in correlated_ips if c and not c.startswith(('192.168.', '10.', '172.', '127.'))]
        
        # 4. Analisi pattern
        signatures = Counter(e.get('signature', 'Unknown') for e in ip_events)
        protocols = Counter((e.get('app_proto') or 'unknown').upper() for e in ip_events)
        
        # 5. Timeline estesa
        ip_events_sorted = sorted(ip_events, key=lambda x: x.get('timestamp', ''))
        first_seen = ip_events_sorted[0].get('timestamp', 'N/A') if ip_events_sorted else 'N/A'
        last_seen = ip_events_sorted[-1].get('timestamp', 'N/A') if ip_events_sorted else 'N/A'
        
        # 6. Costruzione report
        report = []
        report.append(f"🧠 **INTELLIGENCE REPORT ESTESO — `{ip}`**")
        report.append(f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        report.append("")
        
        # Sezione Identità
        report.append("🆔 **IDENTITÀ**")
        report.append(f"- Paese: {geo.get('flag', '🌐')} `{geo.get('country', 'N/A')}`")
        report.append(f"- Città: `{geo.get('city', 'N/A')}`")
        report.append(f"- ISP: `{geo.get('isp', 'N/A')}`")
        report.append(f"- ASN Info: {asn_info}")
        report.append("")
        
        # Sezione Suricata
        report.append("📊 **SURICATA ANALYSIS**")
        report.append(f"- Eventi totali: `{len(ip_events)}`")
        report.append(f"- First seen: `{first_seen}`")
        report.append(f"- Last seen: `{last_seen}`")
        report.append(f"- Top signatures: {', '.join([f'`{sig}` ({n})' for sig, n in signatures.most_common(3)]) if signatures else 'Nessuna'}")
        report.append(f"- Protocolli: {', '.join([f'`{p}` ({n})' for p, n in protocols.most_common(3)]) if protocols else 'Nessuno'}")
        report.append("")
        
        # Sezione Pivot
        report.append("🔗 **PIVOT ANALYSIS**")
        report.append(f"- IP correlati: `{len(correlated_ips)}`")
        if correlated_ips[:5]:
            for c_ip in correlated_ips[:5]:
                c_geo = geoip_lookup(c_ip) or {}
                report.append(f"  • `{c_ip}` {c_geo.get('flag', '🌐')} {c_geo.get('country', 'N/A')}")
        report.append("")
        
        # Sezione Recommendations
        report.append("💡 **RECOMMENDATIONS**")
        if len(ip_events) > 100:
            report.append("- ⚠️ **ALTO VOLUME**: Investigare eventi correlati")
            report.append("- Verificare presenza di IOC in altri sistemi")
        elif len(ip_events) > 20:
            report.append("- ⚠️ **VOLUME MEDIO**: Monitorare attentamente")
            report.append("- Correlare con altri eventi di sicurezza")
        else:
            report.append("- ✅ **VOLUME BASSO**: Traffico apparentemente benigno")
            report.append("- Monitoraggio standard")
        
        report.append("")
        report.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        
        return '\n'.join(report)
        
    except Exception as e:
        return f"❌ Errore durante la generazione del report CTI esteso: {str(e)}"
