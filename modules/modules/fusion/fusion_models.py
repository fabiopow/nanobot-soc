# modules/fusion/fusion_models.py

from datetime import datetime

def create_fused_event(process=None, network=None, fingerprints=None, intel=None, behavior=None):
    """
    Crea un FusedEvent standardizzato (v2.0).
    Integrazione TLS-Intelligence avanzata per JA3/JA3S, Reputazione e Score.
    Tutti i moduli (Fusion, Intel, Oracle, Cluster) useranno questa struttura.
    """

    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",

        # --- PROCESSO ---
        "process": {
            "pid": process.get("pid") if process else None,
            "name": process.get("name") if process else "unknown",
            "path": process.get("path") if process else None,
            "user": process.get("user") if process else None,
            "hash": process.get("hash") if process else None,

            # fingerprint librerie SSL (Memory Forensics Lite)
            "lib_fingerprint": {
                "ssl_library": process.get("ssl_library") if process else None,
                "is_static": process.get("is_static") if process else False,
                "modules": process.get("modules") if process else []
            }
        },

        # --- NETWORK ---
        "network": {
            "proto": network.get("proto") if network else "TCP",
            "src": network.get("src") if network else None,
            "dst": network.get("dst") if network else None,
            "dst_port": network.get("dst_port") if network else None,
            "sni": network.get("sni") if network else None,
            "tls_version": network.get("tls_version") if network else None,

            "status": {
                "decryptable": network.get("decryptable", True),
                "quic_flag": network.get("quic_flag"),
                "ech_used": network.get("ech_used", False)
            }
        },

        # --- FINGERPRINTS ---
        "fingerprints": {
            "ja3": fingerprints.get("ja3") if fingerprints else None,
            "ja3s": fingerprints.get("ja3s") if fingerprints else None,
            "ja4": fingerprints.get("ja4") if fingerprints else None,

            # missing | partial | full | randomized | quic
            "status": fingerprints.get("status") if fingerprints else "missing",

            # anomaly score (0.0 → 1.0)
            "anomaly_score": fingerprints.get("anomaly_score", 0.0) if fingerprints else 0.0
        },

        # --- INTELLIGENCE (PATCH V2.0 - TLS Aware) ---
        "intel": {
            # JA3 (Client)
            "ja3_reputation": intel.get("ja3_reputation", "unknown") if intel else "unknown",
            "ja3_malware_family": intel.get("ja3_malware_family") if intel else None,
            "ja3_threat_score": intel.get("ja3_threat_score", 0) if intel else 0,

            # JA3S (Server)
            "ja3s_reputation": intel.get("ja3s_reputation", "unknown") if intel else "unknown",
            "ja3s_malware_family": intel.get("ja3s_malware_family") if intel else None,
            "ja3s_threat_score": intel.get("ja3s_threat_score", 0) if intel else 0,

            # Infrastruttura
            "asn_reputation": intel.get("asn_reputation", "unknown") if intel else "unknown",
            "domain_reputation": intel.get("domain_reputation", "unknown") if intel else "unknown",

            # Threat level complessivo (Oracle v9 ricalcolerà questo valore)
            "threat_level": intel.get("threat_level", "LOW") if intel else "LOW"
        },

        # --- BEHAVIOR ---
        "behavior": {
            "jitter": behavior.get("jitter") if behavior else None,
            "variance": behavior.get("variance") if behavior else None,
            "beaconing_score": behavior.get("beaconing_score") if behavior else 0.0,
            "quic_behavior": behavior.get("quic_behavior") if behavior else None
        }
    }
