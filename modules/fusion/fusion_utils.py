# modules/fusion/fusion_utils.py

import socket
import struct
import hashlib
import pwd
import os

def hex_to_ip(hex_str):
    """
    Converte l'IP esadecimale di /proc/net/tcp in formato umano.
    Supporta IPv4 e IPv6.
    """
    try:
        # IPv4 → 8 caratteri
        if len(hex_str) == 8:
            raw = bytes.fromhex(hex_str)
            ip = socket.inet_ntoa(raw[::-1])  # reverse endian
            return ip

        # IPv6 → 32 caratteri
        elif len(hex_str) == 32:
            raw = bytes.fromhex(hex_str)
            ip = socket.inet_ntop(socket.AF_INET6, raw)
            return ip

    except Exception:
        pass

    return None


def get_username_by_uid(uid):
    """
    Converte un UID numerico nel nome utente reale.
    """
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except Exception:
        return f"uid:{uid}"


def sanitize_string(data, max_len=3000):
    """
    Pulisce cmdline e path da caratteri nulli o simboli illegali.
    Riduce la lunghezza per evitare crash Telegram.
    """
    if not data:
        return ""

    try:
        # Rimuove caratteri nulli
        data = data.replace("\x00", " ")

        # Rimuove caratteri non stampabili
        data = "".join(c for c in data if c.isprintable())

        # Limita la lunghezza
        if len(data) > max_len:
            data = data[:max_len] + " ...[truncated]"

        return data

    except Exception:
        return "[unreadable]"


def calculate_file_hash(path):
    """
    Calcola SHA256 del binario identificato.
    Utile per Threat Intel, IOC, correlazioni.
    """
    if not path or not os.path.isfile(path):
        return None

    try:
        sha256 = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    except Exception:
        return None

