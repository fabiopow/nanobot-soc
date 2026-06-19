# /opt/nanobot/modules/osquery_handler.py
import subprocess
import json

def run_osquery(query):
    """Esegue una query SQL su osquery e restituisce il risultato formattato."""
    try:
        # Sicurezza: blocca query multiple
        if ";" in query.strip():
            return "❌ **Query non valida:** carattere ';' non permesso."

        cmd = ["osqueryi", "--json", query]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)

        if result.returncode != 0:
            return f"❌ **Errore SQL:**\n`{result.stderr.strip()}`"

        data = json.loads(result.stdout)

        if not data:
            return "✅ **Query completata:** Nessun risultato trovato."

        output = "📊 **OSQUERY RESULT**\n\n"

        for i, row in enumerate(data[:10]):
            line = " | ".join([f"*{k}*: `{v}`" for k, v in row.items()])
            output += f"{i+1}. {line}\n\n"

        if len(data) > 10:
            output += f"⚠️ *Mostrate solo 10 righe su {len(data)} totali.*"

        return output

    except Exception as e:
        return f"❌ **Errore critico Osquery:** {str(e)}"
