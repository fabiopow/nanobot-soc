#!/usr/bin/env python3
# /opt/nanobot/modules/shared_logic.py

import logging
from modules.sensors.socket_shifter import build_socket_table
from modules.sensors.mem_hunter import scan_memory_processes
from modules.fusion.fusion_engine import correlate_flows_with_processes

logger = logging.getLogger("nanobot.shared_logic")

def get_process_list():
    """
    Ritorna la lista grezza dei processi attivi con mappatura socket.
    """
    try:
        _, process_list = build_socket_table()
        return process_list
    except Exception as e:
        logger.error(f"Errore nel recupero della lista processi: {e}")
        return []

def get_risk_map(min_score=1):
    """
    Esegue una scansione proattiva dello stato del sistema e calcola il rischio.
    """
    try:
        # 1. Recupero dati dai sensori
        socket_table, process_list = build_socket_table()
        mem_results = scan_memory_processes()

        # 2. Arricchimento memoria
        mem_index = {m["pid"]: m for m in mem_results if "pid" in m}
        for p in process_list:
            pid = p.get("pid")
            if pid in mem_index:
                p.update(mem_index[pid])

        # 3. Analisi tramite Fusion Engine (Analisi Proattiva)
        fused = correlate_flows_with_processes(
            process_list=process_list,
            flow_list=[],
            tls_list=[],
            dns_list=[]
        )

        # 4. Patch: Estrazione Score e Sorting (v14.1-patch)
        def extract_score(p):
            return p.get("risk_score") or p.get("risk") or 0

        suspicious_procs = [p for p in fused if extract_score(p) >= min_score]
        return sorted(suspicious_procs, key=extract_score, reverse=True)

    except Exception as e:
        logger.error(f"Errore durante il calcolo della Risk Map: {e}")
        return []

def get_engine_status():
    """
    Ritorna lo stato di salute dei sensori del Nanobot.
    """
    return {
        "status": "online",
        "active_sensors": ["socket_shifter", "mem_hunter", "fusion_engine", "ja3_intel"],
        "version": "14.1"
    }
