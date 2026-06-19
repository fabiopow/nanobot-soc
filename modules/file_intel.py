# modules/file_intel.py

import hashlib
import math
import mimetypes
import os

def calc_hashes(path):
    """Calcola MD5, SHA1, SHA256."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest()
    }


def calc_entropy(path):
    """Calcola entropia Shannon del file."""
    with open(path, "rb") as f:
        data = f.read()

    if not data:
        return 0.0

    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1

    entropy = 0.0
    for count in freq.values():
        p = count / len(data)
        entropy -= p * math.log2(p)

    return round(entropy, 4)


def detect_mime(path):
    """Rileva MIME type."""
    mime, _ = mimetypes.guess_type(path)
    return mime or "unknown"


def analyze_file(path):
    """Analisi completa file estratto."""
    info = {
        "path": path,
        "size": os.path.getsize(path),
        "mime": detect_mime(path),
        "entropy": calc_entropy(path),
        "hashes": calc_hashes(path)
    }

    # Indicatori sospetti
    indicators = []
    if info["entropy"] > 7.5:
        indicators.append("Alta entropia (possibile cifratura o compressione)")

    if info["mime"] == "application/octet-stream":
        indicators.append("File binario generico")

    info["indicators"] = indicators

    return info
