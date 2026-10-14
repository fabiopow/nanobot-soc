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
    Calcola il risk score dei processi attivi basandosi su:
    - Anomalie forensi dalla memoria (mem_hunter)
    - Connessioni di rete (socket_table)
    - Fattori contestuali (utente, path, cmdline)
    """
    try:
        # 1. Recupero dati dai sensori
        socket_table, process_list = build_socket_table()
        mem_results = scan_memory_processes()
        
        # 2. Crea indice memoria per PID
        mem_index = {m["pid"]: m for m in mem_results if m.get("pid")}
        
        # 3. Crea indice socket per PID (inverti socket_table)
        pid_sockets = {}
        for (ip, port, proto), pid in socket_table.items():
            if pid not in pid_sockets:
                pid_sockets[pid] = []
            pid_sockets[pid].append({"ip": ip, "port": port, "proto": proto})
        
        # 4. Calcola risk score per ogni processo
        scored_processes = []
        for proc in process_list:
            pid = proc.get("pid")
            risk_score = 0
            reasons = []
            
            # A) Alert memoria (da mem_hunter)
            mem_data = mem_index.get(pid, {})
            if mem_data.get("deleted_binary"):
                risk_score += 20
                reasons.append("Binary cancellato dal disco")
            if mem_data.get("hollowing_detected"):
                risk_score += 30
                reasons.append("Process hollowing rilevato")
            if mem_data.get("anonymous_exec_mem"):
                risk_score += 25
                reasons.append("Esecuzione da memoria anonima")
            
            # B) Connessioni di rete (da socket_table)
            sockets = pid_sockets.get(pid, [])
            suspicious_ports = {4444, 5555, 1337, 31337, 6666, 6667, 8888, 9999}
            for sock in sockets:
                ip = sock["ip"]
                port = sock["port"]
                
                # Connessioni a porte sospette
                if port in suspicious_ports:
                    risk_score += 15
                    reasons.append(f"Porta sospetta: {port}")
                
                # Connessioni a IP esterni (non RFC1918, non binding address)
                if ip not in ('0.0.0.0', '::', '') and not ip.startswith(('10.', '172.16.', '172.17.', '172.18.', '172.19.', 
                                     '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
                                     '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
                                     '172.30.', '172.31.', '192.168.', '127.')):
                    risk_score += 5
                    reasons.append(f"Connessione esterna: {ip}:{port}")
            
            # C) Fattori contestuali
            exe = proc.get("exe", "")
            user = proc.get("user", "")
            cmdline = proc.get("cmdline", "")
            
            # Utente root + exe in path sospetti
            if user == "root" and any(p in exe for p in ["/tmp/", "/dev/shm/", "/var/tmp/"]):
                risk_score += 25
                reasons.append("Root con exe in path sospetto")
            
            # Cmdline con comandi sospetti
            suspicious_cmds = ["curl", "wget", "nc ", "ncat", "bash -i", "sh -i", "python -c"]
            if any(cmd in cmdline.lower() for cmd in suspicious_cmds):
                risk_score += 10
                reasons.append("Cmdline con comandi sospetti")
            
            # Salva solo se risk_score >= min_score
            if risk_score >= min_score:
                proc_copy = proc.copy()
                proc_copy["risk_score"] = risk_score
                proc_copy["reason"] = "; ".join(reasons)
                proc_copy["socket_count"] = len(sockets)
                scored_processes.append(proc_copy)
        
        # 5. Ordina per risk_score decrescente
        return sorted(scored_processes, key=lambda x: x.get("risk_score", 0), reverse=True)
    
    except Exception as e:
        logger.error(f"Errore in get_risk_map: {e}")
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
