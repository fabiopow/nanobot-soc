from datetime import datetime

def create_fused_event_v3(
    process=None,
    network=None,
    tls=None,
    dns=None,
    intel=None,
    mitre=None
):
    # Inizializzazione sicura per evitare crash
    p = process or {}
    n = network or {}
    t = tls or {}
    d = dns or {}
    i = intel or {}
    m = mitre or {}

    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",

        # 🧩 PROCESSO (Sysmon / Osquery / eBPF)
        "process": {
            "pid": p.get("pid"),
            "name": p.get("name"),
            "exe": p.get("exe"),
            "cmdline": p.get("cmdline"),
            "user": p.get("user"),
            "cwd": p.get("cwd"),
            "container": p.get("container"),  # docker/podman
            "risk": p.get("risk", 0),

            # Flag di correlazione certa
            "fused": True if p.get("pid") else False
        },

        # 🌐 NETWORK FLOW (Suricata)
        "network": {
            "src_ip": n.get("src_ip"),
            "src_port": n.get("src_port"),
            "dst_ip": n.get("dst_ip"),
            "dst_port": n.get("dst_port"),
            "proto": n.get("proto"),
            "flow_id": n.get("flow_id"),
            "sni": n.get("sni"),
            "bytes_out": n.get("bytes_out"),
            "bytes_in": n.get("bytes_in"),

            # Flag di correlazione processo ↔ flusso
            "fused": True if n.get("flow_id") else False
        },

        # 🔐 TLS (JA3 + JA3S + Cert)
        "tls": {
            "ja3": t.get("ja3"),
            "ja3s": t.get("ja3s"),
            "fingerprint_status": t.get("status"),  # good / anomaly / malicious
            "cert_issuer": t.get("cert_issuer"),
            "cert_subject": t.get("cert_subject"),
            "cert_validity": t.get("cert_validity"),

            # Flag TLS presente
            "has_tls": True if t.get("ja3") or t.get("ja3s") else False
        },

        # 📡 DNS (Query + Entropia + Beaconing)
        "dns": {
            "query": d.get("query"),
            "type": d.get("type"),
            "entropy": d.get("entropy"),
            "asn": d.get("asn"),
            "is_dga": d.get("is_dga"),
            "beaconing_score": d.get("beaconing_score"),

            # Flag DNS presente
            "has_dns": True if d.get("query") else False
        },

        # 🧠 INTELLIGENCE (TI locale + OSINT)
        "intel": {
            "asn": i.get("asn"),
            "org": i.get("org"),
            "reputation": i.get("reputation"),
            "vt_score": i.get("vt_score"),
            "abuse_score": i.get("abuse_score"),
            "threat_level": i.get("threat_level"),
        },

        # 🎯 MITRE (Tecniche rilevate)
        "mitre": {
            "techniques": m.get("techniques", []),
            "tactics": m.get("tactics", []),
            "risk": m.get("risk", 0),
        },

        # 🧬 FLAG GENERALE DI FUSIONE
        "fused_event": True
    }
