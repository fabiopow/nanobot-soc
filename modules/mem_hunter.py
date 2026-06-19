#!/usr/bin/env python3
# mem_hunter.py — Nanobot XDR Memory Forensics v3 (Enterprise Edition)
# Revisione 14.2.1 — Hardened, Optimized & memfd Aware

import os
import time

# Cache leggera in memoria per evitare di rileggere /proc troppo spesso
_MEM_CACHE = {}
CACHE_TTL = 5  # secondi

def _from_cache(pid, section):
    key = (pid, section)
    now = time.time()
    if key in _MEM_CACHE:
        ts, alerts = _MEM_CACHE[key]
        if now - ts <= CACHE_TTL:
            return alerts
    return None

def _to_cache(pid, section, alerts):
    key = (pid, section)
    _MEM_CACHE[key] = (time.time(), alerts)

def _is_elf(path):
    """Verifica se il file è un binario ELF valido tramite Magic Bytes."""
    try:
        if not os.path.exists(path): return False
        with open(path, "rb") as f:
            magic = f.read(4)
            return magic == b"\x7fELF"
    except Exception:
        return False

# ---------------------------------------------------------
# 1) LD_PRELOAD Detection
# ---------------------------------------------------------
def detect_ld_preload(pid):
    """Rileva iniezioni tramite variabili d'ambiente LD_PRELOAD."""
    cached = _from_cache(pid, "ld_preload")
    if cached is not None: return cached

    alerts = []
    try:
        env_path = f"/proc/{pid}/environ"
        if os.path.exists(env_path):
            with open(env_path, "rb") as f:
                env_vars = f.read().split(b'\0')
                for var in env_vars:
                    if b"LD_PRELOAD" in var:
                        try:
                            val = var.split(b'=')[-1].decode(errors='ignore').strip()
                            if val:
                                alerts.append(f"💉 LD_PRELOAD Injection: `{val}`")
                        except:
                            continue
    except Exception:
        pass

    _to_cache(pid, "ld_preload", alerts)
    return alerts

# ---------------------------------------------------------
# 2) Deleted Libraries & memfd Detection
# ---------------------------------------------------------
def detect_deleted_libraries(pid):
    """Rileva librerie caricate ma rimosse o mapping memfd in RAM."""
    cached = _from_cache(pid, "deleted_libs")
    if cached is not None: return cached

    alerts = []
    try:
        maps_path = f"/proc/{pid}/maps"
        if os.path.exists(maps_path):
            with open(maps_path, "r") as f:
                for line in f:
                    if "(deleted)" in line:
                        parts = line.split()
                        if len(parts) > 5:
                            path = parts[-1]
                            perms = parts[1]
                            
                            # Detection specifica memfd (Fileless Injection)
                            if "memfd" in path and "x" in perms:
                                alerts.append(f"🧨 memfd-based Injection: `{path}`")
                            
                            # Detection librerie .so eliminate
                            elif ".so" in path:
                                alerts.append(f"👻 Executable Mapping Deleted: `{path}`")
    except Exception:
        pass

    _to_cache(pid, "deleted_libs", alerts)
    return alerts

# ---------------------------------------------------------
# 3) Suspicious Memory Maps & Path Execution
# ---------------------------------------------------------
def detect_suspicious_memory_maps(pid):
    """Rileva segmenti eseguibili in path non standard (tmp, shm, home)."""
    cached = _from_cache(pid, "suspicious_maps")
    if cached is not None: return cached

    alerts = []
    suspicious_paths = ["/tmp", "/dev/shm", "/var/tmp", "/home/"]
    try:
        maps_path = f"/proc/{pid}/maps"
        if os.path.exists(maps_path):
            with open(maps_path, "r") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) > 5:
                        perms, path = parts[1], parts[-1]
                        if 'x' in perms and any(path.startswith(sp) for sp in suspicious_paths):
                            if not path.endswith(".cache"):
                                alerts.append(f"🚨 Unsafe Path Execution: `{path}` ({perms})")
    except Exception:
        pass

    _to_cache(pid, "suspicious_maps", alerts)
    return alerts

# ---------------------------------------------------------
# 4) Hollowing & RWX Analysis
# ---------------------------------------------------------
def detect_hollowing(pid):
    """Rileva Process Hollowing, segmenti RWX ampi e mappe anonime."""
    cached = _from_cache(pid, "hollowing")
    if cached is not None: return cached

    alerts = []
    try:
        exe_link = os.readlink(f"/proc/{pid}/exe")
        is_jit_engine = any(x in exe_link for x in ["java", "node", "python"])
        
        maps_path = f"/proc/{pid}/maps"
        if os.path.exists(maps_path):
            with open(maps_path, "r") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) < 2: continue
                    
                    addr_range = parts[0].split('-')
                    perms = parts[1]
                    size = int(addr_range[1], 16) - int(addr_range[0], 16)

                    # 1. RWX segment (Critico se > 4KB e non JIT)
                    if perms.startswith("rwx"):
                        if size > 4096:
                            msg = f"🧠 Critical RWX Segment ({size//1024}KB)"
                            if is_jit_engine: msg += " [JIT Aware]"
                            alerts.append(msg)

                    # 2. Anonymous executable map (x senza file back-end)
                    if "x" in perms and len(parts) == 5:
                        if size > 4096: # Filtriamo piccolissimi segmenti di overhead
                            alerts.append(f"🕵️ Anonymous Executable Map ({size//1024}KB)")
    except Exception:
        pass

    _to_cache(pid, "hollowing", alerts)
    return alerts

# ---------------------------------------------------------
# 5) ELF Mismatch & Non-ELF Executable
# ---------------------------------------------------------
def detect_elf_mismatch_and_weird_exec(pid):
    """Rileva mapping eseguibili che puntano a file non-ELF o camuffati."""
    cached = _from_cache(pid, "elf_mismatch")
    if cached is not None: return cached

    alerts = []
    suspicious_roots = ["/tmp", "/dev/shm", "/var/tmp", "/home/"]

    try:
        maps_path = f"/proc/{pid}/maps"
        if os.path.exists(maps_path):
            with open(maps_path, "r") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) > 5:
                        perms, path = parts[1], parts[-1]
                        if "x" not in perms or not path.startswith("/"): continue
                        
                        is_standard_lib = path.startswith(("/lib", "/usr/lib")) and ".so" in path
                        if not is_standard_lib:
                            if not _is_elf(path):
                                alerts.append(f"🧩 Executable Map Non-ELF: `{path}`")
                            elif any(path.startswith(root) for root in suspicious_roots):
                                alerts.append(f"🧩 Suspicious ELF in Unsafe Path: `{path}`")
    except Exception:
        pass

    alerts = list(dict.fromkeys(alerts))
    _to_cache(pid, "elf_mismatch", alerts)
    return alerts

# ---------------------------------------------------------
# 6) Orchestratore principale
# ---------------------------------------------------------
def scan_memory_process(pid):
    """Orchestratore della Memory Forensics v3 (Hardened)."""
    alerts = []
    if not os.path.exists(f"/proc/{pid}"):
        return alerts

    alerts.extend(detect_ld_preload(pid))
    alerts.extend(detect_deleted_libraries(pid))
    alerts.extend(detect_suspicious_memory_maps(pid))
    alerts.extend(detect_hollowing(pid))
    alerts.extend(detect_elf_mismatch_and_weird_exec(pid))

    return list(dict.fromkeys(alerts))
