# modules/incident_story.py

def build_incident_story(flows, suri_alerts, wazuh_events, mitre, extracted, ja3, ja3s):
    """
    Correlazione avanzata tra:
    - Top flows
    - Alert Suricata
    - Eventi Wazuh
    - MITRE ATT&CK
    - File estratti
    - Fingerprint TLS (JA3/JA3S)

    Restituisce una narrativa SOC-grade.
    """

    story = []

    # Se non ci sono flussi, non possiamo costruire una storia
    if not flows:
        story.append("Nessun flusso significativo rilevato nel PCAP.")
        return story

    # Ordina i flussi per importanza
    sorted_flows = sorted(flows.items(), key=lambda x: x[1], reverse=True)

    # Prendiamo i primi 5 flussi
    top_flows = sorted_flows[:5]

    for flow, count in top_flows:
        src, dst = flow.split(" → ")

        story.append(f"L’host **{src}** ha comunicato con **{dst}** ({count} pacchetti).")

        # Suricata
        related_suri = [
            a for a in suri_alerts
            if a.get("src_ip") == src or a.get("dest_ip") == dst
        ]

        if related_suri:
            story.append(f"   • Suricata ha rilevato {len(related_suri)} alert su questo flusso.")
        else:
            story.append("   • Nessun alert Suricata associato a questo flusso.")

        # Wazuh
        related_wazuh = [
            e for e in wazuh_events
            if src in str(e) or dst in str(e)
        ]

        if related_wazuh:
            story.append(f"   • Wazuh ha registrato {len(related_wazuh)} eventi correlati.")
        else:
            story.append("   • Nessun evento Wazuh correlato.")

        # MITRE
        if mitre:
            tids = ", ".join([t[0] for t in mitre])
            story.append(f"   • MITRE indica possibili tecniche: {tids}.")
        else:
            story.append("   • Nessuna tecnica MITRE rilevante per questo flusso.")

        # File estratti
        if extracted:
            story.append(f"   • Sono stati estratti {len(extracted)} file dal traffico HTTP.")
        else:
            story.append("   • Nessun file estratto dal traffico HTTP.")

        # TLS JA3/JA3S
        if ja3 or ja3s:
            story.append("   • Il traffico TLS presenta fingerprint JA3/JA3S.")
        else:
            story.append("   • Nessun fingerprint TLS rilevato.")

        story.append("")  # Riga vuota tra i flussi

    # Conclusione generale
    story.append("Questa correlazione suggerisce un quadro completo dell’attività osservata nel PCAP, utile per valutare rischi e comportamenti anomali.")

    return story
