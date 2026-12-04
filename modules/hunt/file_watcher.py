# /opt/nanobot/modules/hunt/file_watcher.py
import os
import time
import logging
from modules.file_intel import analyze_file

# Configurazione
WATCH_DIR = "/var/log/suricata/files" # Assicurati che esista
LOG_FILE = "/opt/nanobot/logs/file_watcher.log"

logging.basicConfig(filename=LOG_FILE, level=logging.INFO, 
                    format='%(asctime)s - %(levelname)s - %(message)s')

def scan_new_files():
    logging.info(f"👀 Watcher avviato su {WATCH_DIR}")
    seen_files = set()
    
    # Primo check: ignora i file già presenti all'avvio
    if os.path.exists(WATCH_DIR):
        seen_files = set(os.listdir(WATCH_DIR))

    while True:
        try:
            if not os.path.exists(WATCH_DIR):
                time.sleep(10)
                continue
                
            current_files = set(os.listdir(WATCH_DIR))
            new_files = current_files - seen_files
            
            for file_name in new_files:
                file_path = os.path.join(WATCH_DIR, file_name)
                # Aspetta un secondo che Suricata finisca di scrivere
                time.sleep(1) 
                
                if os.path.isfile(file_path):
                    results = analyze_file(file_path)
                    
                    # Logica di Alert
                    if results['entropy'] > 7.2:
                        msg = "⚠️ ALERT FILE SOSPETTO ⚠️\n"
                        msg += f"File: {file_name}\n"
                        msg += f"Entropia: {results['entropy']}\n"
                        msg += f"MIME: {results['mime']}\n"
                        msg += f"Indicatori: {', '.join(results['indicators'])}"
                        print(msg) # Qui potremo poi collegare il bot Telegram
                        logging.warning(f"CRITICO: {file_name} Entropia {results['entropy']}")
                    else:
                        logging.info(f"Safe: {file_name} ({results['entropy']})")
            
            seen_files = current_files
            time.sleep(5) # Polling ogni 5 secondi
            
        except Exception as e:
            logging.error(f"Errore Watcher: {e}")
            time.sleep(5)

if __name__ == "__main__":
    scan_new_files()
