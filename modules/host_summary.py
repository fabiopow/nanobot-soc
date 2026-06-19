import ipaddress
from collections import defaultdict


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _build_host_stats(flows: dict) -> dict:
    """
    flows: dict "src → dst" -> count
    Ritorna:
      {
        ip: {
          "total": int,
          "out": int,
          "in": int,
          "peers": set(...)
        }
      }
    """
    stats = {}
    for key, count in flows.items():
        try:
            src, dst = key.split(" → ")
        except ValueError:
            continue

        if src not in stats:
            stats[src] = {"total": 0, "out": 0, "in": 0, "peers": set()}
        if dst not in stats:
            stats[dst] = {"total": 0, "out": 0, "in": 0, "peers": set()}

        stats[src]["total"] += count
        stats[src]["out"] += count
        stats[src]["peers"].add(dst)

        stats[dst]["total"] += count
        stats[dst]["in"] += count
        stats[dst]["peers"].add(src)

    return stats


def _classify_role(ip: str, s: dict) -> str:
    """
    Ruoli possibili:
      - server
      - client
      - pivot
      - noise
    """
    total = s["total"]
    out_c = s["out"]
    in_c = s["in"]

    # Rumore puro: pochissimo traffico
    if total < 10:
        return "noise"

    # Host interni: distinguiamo client/server/pivot
    if _is_private(ip):
        if out_c > in_c * 2:
            return "client"
        if in_c > out_c * 2:
            return "server"
        return "pivot"

    # Host esterni
    if total < 20:
        return "noise"
    if out_c > in_c * 2:
        return "client"
    if in_c > out_c * 2:
        return "server"
    return "pivot"


def _build_indicators(ip: str, s: dict, mitre, suri_alerts, ja3, ja3s) -> list:
    indicators = []
    total = s["total"]

    # High Volume
    if total >= 1000:
        indicators.append("High Volume")

    # MITRE: se ci sono tecniche mappate e l'host è interno
    # oppure ha traffico non banale
    if mitre and ( _is_private(ip) or total >= 500 ):
        indicators.append("MITRE")

    # TLS: se l'IP compare in fingerprint TLS (non abbiamo mapping diretto,
    # quindi usiamo solo presenza globale come contesto, non come indicatore per-host)
    # -> lasciamo fuori per non "sporcare" troppo.

    if not indicators:
        indicators.append("nessun indicatore")

    return indicators


def build_host_summary(flows, suri_alerts, wazuh_events, mitre, ja3, ja3s):
    """
    Ritorna una lista di righe tipo:
      "192.168.1.54 — ruolo: server, traffico: 13723 pkt, indicatori: High Volume, MITRE"
    """
    stats = _build_host_stats(flows)

    # Ordiniamo per traffico totale decrescente
    ordered = sorted(stats.items(), key=lambda x: x[1]["total"], reverse=True)

    lines = []
    for ip, s in ordered:
        role = _classify_role(ip, s)
        indicators = _build_indicators(ip, s, mitre, suri_alerts, ja3, ja3s)
        ind_str = ", ".join(indicators)
        lines.append(
            f"{ip} — ruolo: {role}, traffico: {s['total']} pkt, indicatori: {ind_str}"
        )

    return lines


def build_flow_graph_summary(flows: dict, max_edges: int = 20):
    """
    Costruisce un mini-grafico testuale dei nodi (bidirezionale):
      "A ↔ B (N pkt bidirezionali)"
    dove N è la somma dei pacchetti A→B e B→A.
    """
    bidir = defaultdict(int)

    for key, count in flows.items():
        try:
            src, dst = key.split(" → ")
        except ValueError:
            continue

        # Normalizziamo la coppia in modo che (A,B) == (B,A)
        if src < dst:
            pair = (src, dst)
        else:
            pair = (dst, src)

        bidir[pair] += count

    ordered = sorted(bidir.items(), key=lambda x: x[1], reverse=True)[:max_edges]

    lines = []
    for (a, b), total in ordered:
        lines.append(f"{a} ↔ {b} ({total} pkt bidirezionali)")

    return lines
