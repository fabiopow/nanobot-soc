"""
UBA Anomaly Detection v1.0
Rileva deviazioni dalla baseline comportamentale dell'utente.
"""

def detect_sudo_anomalies(username: str, hour: int, command: str, ip: str, profile: dict) -> list:
    """
    Analizza un evento sudo rispetto alla baseline e restituisce una lista di anomalie rilevate.
    Ogni anomalia ha un 'weight' (peso) per il calcolo del rischio.
    """
    anomalies = []
    
    # 1. Anomalia Oraria (se l'utente ha una baseline e questa ora non è mai stata vista)
    # Diamo un po' di tolleranza: se è la prima volta che vediamo l'utente, non è un'anomalia
    if profile["total_events"] > 3 and hour not in profile["usual_hours"]:
        anomalies.append({
            "type": "UNUSUAL_HOUR",
            "severity": "MEDIUM",
            "weight": 30,
            "details": f"Attività in orario insolito (ore {hour:02d}:00). Mai osservato prima in questa fascia."
        })

    # 2. Anomalia Comando (comando sudo mai eseguito da questo utente)
    if profile["total_events"] > 3 and command not in profile["usual_commands"]:
        anomalies.append({
            "type": "UNUSUAL_COMMAND",
            "severity": "HIGH",
            "weight": 40,
            "details": f"Esecuzione di comando sudo mai osservato in precedenza: '{command}'"
        })

    # 3. Anomalia IP (origine diversa dal solito, escludendo 'localhost')
    if ip and ip != "localhost" and profile["total_events"] > 3 and ip not in profile["usual_ips"]:
        anomalies.append({
            "type": "UNUSUAL_IP",
            "severity": "MEDIUM",
            "weight": 25,
            "details": f"Accesso da un indirizzo IP mai osservato per questo utente: {ip}"
        })

    return anomalies
