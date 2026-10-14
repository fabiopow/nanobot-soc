# /opt/nanobot/modules/sensors/mem_hunter.py

"""
MEMORY FORENSICS LITE v1.1 (Roadmap v14 → v15-ready)
----------------------------------------------------
Obiettivi:
1. Deleted Binary Check
2. Memory vs Disk Mismatch (Process Hollowing)
3. Anonymous Executable Memory (r-xp senza file) → Hollowing / Injection
4. Zero-Crash
"""

import os
import hashlib
import logging

logger = logging.getLogger("nanobot.mem_hunter")

PROC_ROOT = "/proc"


def _safe_readlink(path):
    try:
        return os.readlink(path)
    except Exception:
        return None


def _hash_file(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
            return hashlib.sha256(data).hexdigest()
    except Exception:
        return None


def _hash_memory_exe(pid):
    exe_path = os.path.join(PROC_ROOT, str(pid), "exe")
    real_path = _safe_readlink(exe_path)
    if not real_path:
        return None
    return _hash_file(real_path)


def _is_deleted_binary(exe_path):
    if not exe_path:
        return False
    return "(deleted)" in exe_path


def _detect_memory_disk_mismatch(pid, exe_path):
    if not exe_path or "(deleted)" in exe_path:
        return False

    disk_hash = _hash_file(exe_path)
    mem_hash = _hash_memory_exe(pid)

    if not disk_hash or not mem_hash:
        return False

    return disk_hash != mem_hash


def _has_anonymous_executable_memory(pid):
    """
    Cerca in /proc/<pid>/maps segmenti r-xp senza file associato.
    Questo è tipico di:
    - code injection
    - process hollowing avanzato
    - reflective loaders
    """
    maps_path = os.path.join(PROC_ROOT, str(pid), "maps")
    if not os.path.exists(maps_path):
        return False

    try:
        with open(maps_path, "r") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) < 5:
                    continue

                addr, perms = parts[0], parts[1]
                path = parts[-1] if len(parts) >= 6 else ""

                # Cerchiamo segmenti eseguibili
                if "x" not in perms:
                    continue

                # Se non c'è un path reale → memoria anonima eseguibile
                # Esempi sospetti:
                # - nessun path
                # - "[anon]"
                # - "[heap]" con x (molto raro)
                if path == "" or path.startswith("[anon]"):
                    return True

        return False
    except Exception:
        return False


def scan_memory_processes():
    """
    Scansione completa dei processi in memoria.
    Ritorna una lista di dict:
    {
        "pid": 1234,
        "exe": "/usr/bin/python3 (deleted)",
        "deleted_binary": True/False,
        "hollowing_detected": True/False,
        "anonymous_exec_mem": True/False,
        "risk": 0-100
    }
    """
    results = []

    for pid in os.listdir(PROC_ROOT):
        if not pid.isdigit():
            continue

        pid_int = int(pid)
        exe_path = _safe_readlink(os.path.join(PROC_ROOT, pid, "exe"))

        deleted = _is_deleted_binary(exe_path)
        hollow = _detect_memory_disk_mismatch(pid_int, exe_path)
        anon_exec = _has_anonymous_executable_memory(pid_int)

        risk = 0
        if deleted:
            risk += 60
        if hollow:
            risk += 80
        if anon_exec:
            risk += 70

        if risk > 100:
            risk = 100

        results.append({
            "pid": pid_int,
            "exe": exe_path,
            "deleted_binary": deleted,
            "hollowing_detected": hollow,
            "anonymous_exec_mem": anon_exec,
            "risk": risk
        })

    return results


def get_suspicious_processes(min_risk=50):
    all_procs = scan_memory_processes()
    return [p for p in all_procs if p["risk"] >= min_risk]
