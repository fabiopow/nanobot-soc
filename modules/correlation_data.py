import datetime
from modules.intelligence import load_events


# -----------------------------
# Utility: parse timestamp
# -----------------------------
def _parse_ts(ts):
    try:
        return datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except:
        return None


# -----------------------------
# Fasce temporali F1–F4
# -----------------------------
WINDOWS = {
    "F1": datetime.timedelta(seconds=20),
    "F2": datetime.timedelta(minutes=1),
    "F3": datetime.timedelta(minutes=3),
    "F4": datetime.timedelta(minutes=7),
}


# -----------------------------
# Filtri avanzati IP
# -----------------------------
def _is_valid_ip(ip, pivot=None):
    if not ip:
        return False

    # IPv6 link-local
    if ip.startswith("fe80:"):
        return False

    # IPv6 unspecified
    if ip == "0000:0000:0000:0000:0000:0000:0000:0000":
        return False

    # IPv4 unspecified
    if ip == "0.0.0.0":
        return False

    # Broadcast
    if ip == "192.168.1.255":
        return False

    # Multicast SSDP
    if ip == "239.255.255.250":
        return False

    # Se è l'IP pivot, sempre valido
    if pivot and ip == pivot:
        return True

    # IP interni sempre validi
    if ip.startswith("192.168.1."):
        return True

    # Endpoint esterni: validi solo se TLS o DNS
    return False


# -----------------------------
# Carica eventi Suricata (INTELLIGENTE)
# -----------------------------
def _load_events(pivot_ip):
    events = load_events()
    out = []

    # 🔥 LIMITA AGLI ULTIMI 5 MINUTI
    now = datetime.datetime.utcnow().replace(tzinfo=datetime.timezone.utc)
    cutoff = now - datetime.timedelta(minutes=5)

    for e in events:
        if not isinstance(e, dict):
            continue

        ts = e.get("timestamp")
        if not ts:
            continue

        dt = _parse_ts(ts)
        if not dt:
            continue

        # 🔥 FILTRO TEMPORALE
        if dt < cutoff:
            continue

        src = e.get("src_ip")
        dst = e.get("dest_ip")

        # 🔥 FILTRO AVANZATO IP
        if not _is_valid_ip(src, pivot_ip) and not _is_valid_ip(dst, pivot_ip):
            continue

        # 🔥 FILTRO EVENT TYPE (solo quelli utili)
        etype = e.get("event_type")
        if etype not in ("flow", "tls", "dns", "http", "alert"):
            continue

        out.append({
            "timestamp": dt,
            "src_ip": src,
            "dest_ip": dst,
            "event": e,
        })

    return out[:2000]  # 🔥 LIMITATORE DI EVENTI


# -----------------------------
# Calcola fasce temporali
# -----------------------------
def _detect_windows(t1, t2):
    delta = abs(t1 - t2)

    active = []
    for name, win in WINDOWS.items():
        if delta <= win:
            active.append(name)

    return active


# -----------------------------
# Score temporale (INTELLIGENTE)
# -----------------------------
def _score_windows(windows):
    score = 0
    if "F1" in windows:
        score += 5
    if "F2" in windows:
        score += 3
    if "F3" in windows:
        score += 1
    return score  # 🔥 F4 non aggiunge score


# -----------------------------
# Correlazione singolo IP
# -----------------------------
def correlate_ip_data(ip):
    events = _load_events(ip)
    if not events:
        return []

    # Eventi dell'IP pivot
    pivot_events = [e for e in events if e["src_ip"] == ip or e["dest_ip"] == ip]

    results = {}

    for pe in pivot_events:
        t1 = pe["timestamp"]

        for e in events:
            if e is pe:
                continue

            # IP correlato
            ip2 = e["src_ip"] if e["src_ip"] != ip else e["dest_ip"]
            if not _is_valid_ip(ip2, ip):
                continue

            # Fasce temporali
            windows = _detect_windows(t1, e["timestamp"])
            if not windows:
                continue

            score = _score_windows(windows)
            if score < 3:  # 🔥 SOGLIA MINIMA
                continue

            if ip2 not in results:
                results[ip2] = {
                    "ip": ip2,
                    "score": 0,
                    "windows": set(),
                    "events": [],
                }

            results[ip2]["score"] += score
            results[ip2]["windows"].update(windows)
            results[ip2]["events"].append(e["event"])

    # Converti windows in lista
    for r in results.values():
        r["windows"] = sorted(list(r["windows"]))

    # 🔥 FILTRO DI SIGNIFICATIVITÀ
    results = [r for r in results.values() if r["score"] >= 10]

    # Ordina per score
    return sorted(results, key=lambda x: x["score"], reverse=True)


# -----------------------------
# Correlazione multi-IP
# -----------------------------
def correlate_multi(ip_list):
    combined = {}

    for ip in ip_list:
        data = correlate_ip_data(ip)
        for r in data:
            ip2 = r["ip"]
            if ip2 not in combined:
                combined[ip2] = {
                    "ip": ip2,
                    "score": 0,
                    "windows": set(),
                    "events": [],
                }
            combined[ip2]["score"] += r["score"]
            combined[ip2]["windows"].update(r["windows"])
            combined[ip2]["events"].extend(r["events"])

    for r in combined.values():
        r["windows"] = sorted(list(r["windows"]))

    # 🔥 FILTRO DI SIGNIFICATIVITÀ
    combined = [r for r in combined.values() if r["score"] >= 10]

    return sorted(combined, key=lambda x: x["score"], reverse=True)
