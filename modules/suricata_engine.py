import subprocess
import shlex
import os
from datetime import datetime, timedelta

# Percorso standard di Suricata (modificalo se necessario)
EVE_LOG_PATH = "/var/log/suricata/eve.json"

def get_suricata_frequency(ip: str, days: int = 7) -> list:
    """
    Estrae il conteggio degli eventi giornalieri per un IP specifico.
    Restituisce una lista di interi (es: [0, 5, 12, 0, 0, 3, 10]).
    """
    now = datetime.now()
    # Creiamo il dizionario delle date target (ultimi N giorni)
    target_days = [(now - timedelta(days=i)).strftime('%Y-%m-%d') for i in range(days)]
    stats = {d: 0 for d in target_days}

    if not os.path.exists(EVE_LOG_PATH):
        return [0] * days

    try:
        # OTTIMIZZAZIONE: Usiamo grep per filtrare l'IP e le date nel file grezzo.
        # È infinitamente più veloce del parsing JSON riga per riga in Python.
        date_pattern = "\\|".join(target_days)
        safe_ip = shlex.quote(ip)
        cmd = f"grep {safe_ip} {EVE_LOG_PATH} | grep -E '{date_pattern}'"
        
        # Eseguiamo il comando shell
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        # Analizziamo l'output di grep
        for line in result.stdout.splitlines():
            try:
                # Estrazione veloce della data dal timestamp (senza json.loads completo)
                # Formato tipico: "timestamp":"2026-04-22T..."
                t_idx = line.find('"timestamp":"') + 13
                date_part = line[t_idx:t_idx+10] # Prende "YYYY-MM-DD"
                
                if date_part in stats:
                    stats[date_part] += 1
            except:
                continue
    except Exception:
        # In caso di errore (es. file troppo grande per il buffer), restituiamo zeri
        pass

    # Restituisce i valori ordinati cronologicamente (dal più vecchio al più recente)
    return [stats[d] for d in sorted(stats.keys())]
