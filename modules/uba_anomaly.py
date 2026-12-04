"""
UBA Anomaly Detection v2.0
Rileva deviazioni dalla baseline comportamentale dell'utente (Sudo + SSH Login).
"""

def detect_sudo_anomalies(username: str, hour: int, command: str, ip: str, profile: dict) -> list:
    anomalies = []
    if profile["total_events"] > 3 and hour not in profile["usual_hours"]:
        anomalies.append({
            "type": "UNUSUAL_HOUR",
            "severity": "MEDIUM",
            "weight": 30,
            "details": f"Attività in orario insolito (ore {hour:02d}:00). Mai osservato prima in questa fascia."
        })
    if profile["total_events"] > 3 and command not in profile["usual_commands"]:
        anomalies.append({
            "type": "UNUSUAL_COMMAND",
            "severity": "HIGH",
            "weight": 40,
            "details": f"Esecuzione di comando sudo mai osservato in precedenza: '{command}'"
        })
    if ip and ip != "localhost" and profile["total_events"] > 3 and ip not in profile["usual_ips"]:
        anomalies.append({
            "type": "UNUSUAL_IP",
            "severity": "MEDIUM",
            "weight": 25,
            "details": f"Accesso da un indirizzo IP mai osservato per questo utente: {ip}"
        })
    return anomalies

def detect_login_anomalies(username: str, hour: int, ip: str, profile: dict) -> list:
    """
    Analizza un evento di login SSH rispetto alla baseline e restituisce una lista di anomalie.
    """
    anomalies = []
    
    # 1. Anomalia Oraria
    if profile["total_events"] > 2 and hour not in profile["usual_hours"]:
        anomalies.append({
            "type": "LOGIN_UNUSUAL_HOUR",
            "severity": "MEDIUM",
            "weight": 30,
            "details": f"Login SSH in orario insolito (ore {hour:02d}:00). Mai osservato prima."
        })

    # 2. Anomalia IP (Nuovo indirizzo di provenienza)
    if ip and ip != "localhost" and profile["total_events"] > 2 and ip not in profile["usual_ips"]:
        anomalies.append({
            "type": "LOGIN_UNUSUAL_IP",
            "severity": "HIGH",
            "weight": 45,
            "details": f"Login SSH da un indirizzo IP mai osservato per questo utente: {ip}"
        })

    return anomalies
