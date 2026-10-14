from modules.telegram_alert import send_alert
import time

# Cache per evitare di inviare 100 alert per lo stesso host nello stesso minuto
ALERT_CACHE = {}

def trigger_high_risk_alert(src, dst, risk_score, data, country=""):
    """Invia una notifica immediata per rischi critici (>= 70)."""
    
    current_time = time.time()
    # Evita lo spam: non ri-notificare lo stesso IP sorgente per 10 minuti
    if src in ALERT_CACHE and (current_time - ALERT_CACHE[src]) < 600:
        return

    # Costruzione del messaggio d'emergenza
    msg = (
        "🚨 <b>CRITICAL RISK ALERT</b> 🚨\n"
        "──────────────────────────────\n"
        f"⚠️ <b>Risk Score: {risk_score}/100</b>\n"
        f"🖥️ <b>Source:</b> <code>{src}</code>\n"
        f"🎯 <b>Target:</b> <code>{dst}</code> {country}\n"
        f"📦 <b>Traffic:</b> {data['bytes'] / (1024*1024):.2f} MB\n"
        f"👤 <b>User:</b> <code>{data.get('ssh_user', 'unknown')}</code>\n"
        "──────────────────────────────\n"
        "<i>Azione consigliata: Verifica immediata connessione SSH o isolamento host.</i>"
    )

    if send_alert(msg, silent=False): # silent=False assicura che il telefono suoni
        ALERT_CACHE[src] = current_time
