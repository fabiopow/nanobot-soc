# modules/anomaly_detection.py
# Rilevamento anomalie avanzato

def detect_anomalies(flows, ja3, mitre, timeline_len):
    anomalies = []

    for flow, count in flows.items():
        src, dst = flow.split(" → ")

        # Volume anomalo
        if count > 5000:
            anomalies.append(f"{flow}: volume anomalo ({count} pkt)")

        # MITRE
        if mitre:
            anomalies.append(f"{flow}: tecniche MITRE rilevate")

        # TLS rari
        if src in ja3 and len(ja3[src]) > 3:
            anomalies.append(f"{flow}: JA3 rari o multipli")

        # Timeline densa
        if timeline_len > 10000:
            anomalies.append(f"{flow}: timeline molto densa")

    return anomalies
