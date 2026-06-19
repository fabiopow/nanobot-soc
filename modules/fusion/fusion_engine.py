# /opt/nanobot/modules/fusion/fusion_engine.py

from datetime import datetime
from modules.fusion.fused_event import create_fused_event_v3

"""
NANOBOT FUSION ENGINE v3 (Roadmap v14)
-------------------------------------
Questo motore è il "Cervello" dell'XDR. Correlano dati provenienti da sensori diversi
utilizzando indici in memoria per massimizzare le performance (O(n)).
"""

def _build_process_index(process_list):
    idx = {}
    if not process_list:
        return idx
    for p in process_list:
        try:
            pid = p.get("pid")
            if pid is not None:
                idx[str(pid)] = p
        except Exception:
            continue
    return idx


def _build_tls_index(tls_list):
    idx = {}
    if not tls_list:
        return idx
    for t in tls_list:
        try:
            fid = t.get("flow_id")
            if fid is not None:
                idx[str(fid)] = t
        except Exception:
            continue
    return idx


def _build_dns_index(dns_list):
    idx = {}
    if not dns_list:
        return idx
    for d in dns_list:
        try:
            fid = d.get("flow_id")
            if fid is not None:
                idx[str(fid)] = d
        except Exception:
            continue
    return idx


def _build_intel_index(intel_list):
    idx = {}
    if not intel_list:
        return idx
    for it in intel_list:
        try:
            ip = it.get("ip")
            if ip:
                idx[str(ip)] = it
        except Exception:
            continue
    return idx


def _build_mitre_from_tags(tags):
    default = {"techniques": [], "tactics": [], "risk": 0}
    if not tags:
        return default

    if isinstance(tags, dict) and "techniques" in tags:
        return tags

    techniques = []
    tactics = []

    for t in tags:
        try:
            if isinstance(t, tuple) and len(t) == 2:
                tech, tact = t
                techniques.append(tech)
                tactics.append(tact)
            elif isinstance(t, dict):
                tech = t.get("technique")
                tact = t.get("tactic")
                if tech: techniques.append(tech)
                if tact: tactics.append(tact)
        except Exception:
            continue

    return {
        "techniques": list(set(techniques)),
        "tactics": list(set(tactics)),
        "risk": min(len(set(techniques)) * 10, 100)
    }


def correlate_flows_with_processes(
    process_list,
    flow_list,
    tls_list=None,
    dns_list=None,
    intel_list=None,
    mitre_tags_by_flow=None
):
    """
    ENGINE CORE: Esegue la fusione multidimensionale.
    Pivot principale: Network Flow.
    """
    proc_idx = _build_process_index(process_list)
    tls_idx = _build_tls_index(tls_list)
    dns_idx = _build_dns_index(dns_list)
    intel_idx = _build_intel_index(intel_list)
    mitre_idx = mitre_tags_by_flow or {}

    fused_results = []

    if not flow_list:
        return []

    for flow in flow_list:
        fid = str(flow.get("flow_id", ""))
        dst_ip = flow.get("dst_ip")

        tls_data = tls_idx.get(fid, {})
        dns_data = dns_idx.get(fid, {})
        intel_data = intel_idx.get(dst_ip, {})

        raw_mitre = mitre_idx.get(fid, [])
        mitre_data = _build_mitre_from_tags(raw_mitre)

        pid = str(flow.get("pid", ""))
        process_data = proc_idx.get(pid, {})

        fused_event = create_fused_event_v3(
            process=process_data,
            network=flow,
            tls=tls_data,
            dns=dns_data,
            intel=intel_data,
            mitre=mitre_data
        )

        fused_results.append(fused_event)

    return fused_results
