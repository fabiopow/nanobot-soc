def classify_signature(sig):
    if not sig:
        return "info"

    s = sig.lower()

    # 1. NOISE & PROTOCOLS
    noise_keywords = [
        "stream", "closewait", "fin out of window", "applayer", 
        "tcp window", "icmp", "generic", "protocol", "heartbeat", "keepalive",
        "tls record", "dns query", "http request"
    ]
    # Rimosso 'unknown' dalla lista sopra per gestirlo qui sotto:
    if "unknown" in s:
        if any(k in s for k in ["tls", "certificate", "issuer", "cipher"]):
            return "suspicious" # Un certificato ignoto merita attenzione
        return "noise" # Un errore TCP ignoto resta rumore

    # 2. CRITICAL (Minacce attive e confermate)
    critical_keywords = [
        "exploit kit", "malware", "ransomware", "critical", "high severity",
        "cve-", "cobalt strike", "metasploit", "trojan", "worm"
    ]
    if any(k in s for k in critical_keywords):
        return "critical"

    # 3. THREAT (Reputazione pessima e attacchi)
    # AGGIUNTO: Spamhaus, DROP list e C2 sono minacce serie
    threat_keywords = [
        "et malware", "attempt", "exploit", "overflow", "sql injection",
        "xss", "rce", "command injection", "botnet", "c2", 
        "spamhaus", "drop listed", "dshield", "blocklist"
    ]
    if any(k in s for k in threat_keywords):
        return "threat"

    # 4. SUSPICIOUS (Comportamenti anomali)
    suspicious_keywords = [
        "tor", "relay", "proxy", "anomaly", "suspicious", "scan",
        "ssh scan", "bruteforce", "et scan", "miner", "cryptonight",
        "dyndns", "unusual"
    ]
    if any(k in s for k in suspicious_keywords):
        return "suspicious"

    return "info"
