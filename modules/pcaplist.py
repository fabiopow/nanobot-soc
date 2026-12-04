import os
from datetime import datetime

OUTPUT_DIR = "/tmp/nanobot/pcap/"


def handle_pcaplist():
    """
    Elenca tutti i file PCAP generati dal bot.
    Mostra ID, nome file, dimensione e timestamp.
    Compatibile con /pcapmini <id> e /pcapfull <id>.
    """

    if not os.path.exists(OUTPUT_DIR):
        return "📦 Nessuna directory PCAP trovata. Nessun file generato."

    files = [
        f for f in os.listdir(OUTPUT_DIR)
        if f.endswith(".pcap")
    ]

    if not files:
        return "📦 Nessun file PCAP disponibile."

    # Ordina per data (più recente per primo)
    files.sort(key=lambda x: os.path.getmtime(os.path.join(OUTPUT_DIR, x)), reverse=True)

    msg = []
    msg.append("📦 **PCAP disponibili**\n")

    for idx, filename in enumerate(files, start=1):
        path = os.path.join(OUTPUT_DIR, filename)

        size_kb = round(os.path.getsize(path) / 1024, 2)
        timestamp = datetime.fromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d %H:%M:%S")

        # Estrae IP dal nome file: <ip>_<timestamp>.pcap
        ip = filename.split("_")[0]

        msg.append(
            f"**{idx}) {filename}**\n"
            f"   • 🕒 `{timestamp}`\n"
            f"   • 📏 {size_kb} KB\n"
            f"   • 🌐 IP: `{ip}`\n"
        )

    msg.append("\nUsa `/pcapmini <id>` per un mini‑report.")
    msg.append("Usa `/pcapfull <id>` per l’analisi completa.")

    return "\n".join(msg)
