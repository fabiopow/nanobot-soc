# /opt/nanobot/modules/sensors/socket_shifter.py
"""
SOCKET SHIFTER v1.0 (Roadmap v14)
---------------------------------
Obiettivo:
Mappare i socket di rete (IP:Porta) ai PID reali leggendo /proc,
per permettere al Fusion Engine di correlare Flow ↔ Processo.

Flusso logico:
1. Legge /proc/net/tcp, /proc/net/udp (IPv4, estendibile a v6)
2. Estrae (local_address, inode)
3. Mappa inode → PID scorrendo /proc/<pid>/fd
4. Restituisce:
   - socket_table: { (ip, port, proto): pid }
   - process_list: lista di process dict compatibili col Fusion Engine
"""
import time
import os
import socket
import struct
import pwd

PROC_ROOT = "/proc"

_CACHE_SOCKET_TABLE = {}
_CACHE_PROCESS_LIST = []
_LAST_BUILD_TIME = 0
CACHE_TTL = 30  # Secondi di validità della cache

def _hex_to_ip_port(hex_ip, hex_port):
    """
    Converte IP e porta da formato esadecimale /proc/net a stringhe leggibili.
    Esempio: '0100007F' -> '127.0.0.1'
    """
    try:
        ip_int = int(hex_ip, 16)
        ip_bytes = struct.pack("<I", ip_int)
        ip_str = socket.inet_ntoa(ip_bytes)
        port_int = int(hex_port, 16)
        return ip_str, port_int
    except Exception:
        return None, None


def _parse_proc_net(path, proto):
    """
    Parsea /proc/net/tcp o /proc/net/udp e ritorna una lista di dict:
    {
        "local_ip": "...",
        "local_port": int,
        "inode": "12345",
        "proto": "tcp" | "udp"
    }
    """
    results = []
    if not os.path.exists(path):
        return results

    try:
        with open(path, "r") as f:
            lines = f.readlines()
    except Exception:
        return results

    # Skip header
    for line in lines[1:]:
        try:
            parts = line.split()
            if len(parts) < 10:
                continue

            local_address = parts[1]
            inode = parts[9]

            ip_hex, port_hex = local_address.split(":")
            ip, port = _hex_to_ip_port(ip_hex, port_hex)
            if not ip or port is None:
                continue

            results.append({
                "local_ip": ip,
                "local_port": port,
                "inode": inode,
                "proto": proto
            })
        except Exception:
            continue

    return results


def _build_inode_to_pid_map():
    """
    Scorre /proc/<pid>/fd e costruisce una mappa inode → pid.
    """
    inode_to_pid = {}

    for pid in os.listdir(PROC_ROOT):
        if not pid.isdigit():
            continue
        pid_path = os.path.join(PROC_ROOT, pid, "fd")
        if not os.path.isdir(pid_path):
            continue

        try:
            for fd in os.listdir(pid_path):
                fd_path = os.path.join(pid_path, fd)
                try:
                    target = os.readlink(fd_path)
                except OSError:
                    continue

                # Esempio: 'socket:[12345]'
                if target.startswith("socket:[") and target.endswith("]"):
                    inode = target.split("[", 1)[1].split("]", 1)[0]
                    inode_to_pid[inode] = int(pid)
        except Exception:
            continue

    return inode_to_pid


def _get_process_info(pid):
    """
    Recupera informazioni base sul processo:
    name, exe, cmdline, user, cwd.
    """
    info = {
        "pid": pid,
        "name": None,
        "exe": None,
        "cmdline": None,
        "user": None,
        "cwd": None,
        "container": None,
        "risk": 0
    }

    proc_dir = os.path.join(PROC_ROOT, str(pid))

    # name
    try:
        with open(os.path.join(proc_dir, "comm"), "r") as f:
            info["name"] = f.read().strip()
    except Exception:
        pass

    # exe
    try:
        info["exe"] = os.readlink(os.path.join(proc_dir, "exe"))
    except Exception:
        pass

    # cmdline
    try:
        with open(os.path.join(proc_dir, "cmdline"), "rb") as f:
            raw = f.read().replace(b"\x00", b" ").strip()
            info["cmdline"] = raw.decode(errors="ignore")
    except Exception:
        pass

    # cwd
    try:
        info["cwd"] = os.readlink(os.path.join(proc_dir, "cwd"))
    except Exception:
        pass

    # user
    try:
        stat = os.stat(proc_dir)
        uid = stat.st_uid
        info["user"] = pwd.getpwuid(uid).pw_name
    except Exception:
        pass

    return info

def build_socket_table():
    global _CACHE_SOCKET_TABLE, _CACHE_PROCESS_LIST, _LAST_BUILD_TIME
    
    # Se la cache è recente, restituiscila senza scansionare di nuovo il sistema
    if time.time() - _LAST_BUILD_TIME < CACHE_TTL:
        return _CACHE_SOCKET_TABLE, _CACHE_PROCESS_LIST

    # 1. Leggi /proc/net (questo è veloce)
    tcp_entries = _parse_proc_net("/proc/net/tcp", "tcp")
    udp_entries = _parse_proc_net("/proc/net/udp", "udp")
    all_entries = tcp_entries + udp_entries

    # 2. Mappa inode → pid (la parte pesante)
    inode_to_pid = _build_inode_to_pid_map()

    _CACHE_SOCKET_TABLE = {}
    pid_set = set()

    for entry in all_entries:
        inode = entry.get("inode")
        if not inode: continue
        pid = inode_to_pid.get(inode)
        if not pid: continue
        
        key = (entry["local_ip"], entry["local_port"], entry["proto"])
        _CACHE_SOCKET_TABLE[key] = pid
        pid_set.add(pid)

    # 3. Costruisci process_list
    _CACHE_PROCESS_LIST = []
    for pid in pid_set:
        try:
            _CACHE_PROCESS_LIST.append(_get_process_info(pid))
        except Exception:
            continue
            
    _LAST_BUILD_TIME = time.time()
    return _CACHE_SOCKET_TABLE, _CACHE_PROCESS_LIST

def get_pid_for_flow(src_ip, src_port, proto="tcp", socket_table=None):
    """
    Dato un flusso (src_ip, src_port, proto), ritorna il PID se presente.
    Se socket_table non è fornita, la ricostruisce al volo.
    """
    if socket_table is None:
        socket_table, _ = build_socket_table()

    key = (src_ip, int(src_port), proto.lower())
    return socket_table.get(key)


def get_realtime_process_list():
    """
    Helper per ottenere solo la process_list aggiornata,
    da passare direttamente al Fusion Engine.
    """
    _, process_list = build_socket_table()
    return process_list
