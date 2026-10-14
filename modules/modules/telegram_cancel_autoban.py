"""
Comando Telegram /cancel_autoban per annullare ban pending
Con integrazione Adaptive Learning (Fase 5.1)
"""
import sys
sys.path.insert(0, '/opt/nanobot')

def handle_cancel_autoban(message_text, chat_id):
    """
    Gestisce il comando /cancel_autoban <ip>
    Registra automaticamente il feedback per l'Adaptive Learning Engine
    """
    import json
    from modules.telegram_alert import send_alert
    from modules.adaptive_learning import record_false_positive

    # Estrai l'IP dal messaggio
    parts = message_text.split()
    if len(parts) < 2:
        send_alert("❌ Uso corretto: /cancel_autoban <IP>")
        return

    ip = parts[1]

    # Carica la coda pending
    try:
        with open('/opt/nanobot/data/pending_autoban.json', 'r') as f:
            pending = json.load(f)
    except:
        pending = {}

    if ip in pending:
        # Estrai i dati per il feedback
        entry = pending[ip]
        reason = entry.get('reason', '')
        severity = entry.get('severity', '')
        actor_name = entry.get('ban_kwargs', {}).get('actor_name', '')
        campaign_id = entry.get('ban_kwargs', {}).get('campaign_id', '')
        
        # Estrai i vettori dal reason (se presente)
        vectors = []
        if 'correlated vectors' in reason.lower():
            # Pattern: "Autonomous Defense: 3 correlated vectors (JA3_SUSPICIOUS, DNS_ANOMALY, SURICATA_ALERT)"
            import re
            match = re.search(r'\(([^)]+)\)', reason)
            if match:
                vectors = [v.strip() for v in match.group(1).split(',')]
        
        # Rimuovi dalla coda
        del pending[ip]
        with open('/opt/nanobot/data/pending_autoban.json', 'w') as f:
            json.dump(pending, f, indent=2)
        
        # Registra il feedback per Adaptive Learning
        feedback_success = record_false_positive(
            ip=ip,
            reason=reason,
            vectors=json.dumps(vectors) if vectors else '[]',
            severity=severity,
            actor_name=actor_name,
            campaign_id=campaign_id,
            cancelled_by="telegram_operator",
            weight_reduction=0.3,  # Riduci il peso del 30%
            decay_days=30  # Feedback valido per 30 giorni
        )
        
        # Notifica operatore
        if feedback_success:
            send_alert(
                f"✅ Ban pending per {ip} ANNULLATO con successo.\n"
                f"🧠 Feedback registrato per Adaptive Learning.\n"
                f"📊 Vettori: {', '.join(vectors) if vectors else 'N/A'}\n"
                f"⏳ Peso ridotto del 30% per 30 giorni."
            )
            print(f"[CANCEL_AUTOBAN] ✅ Ban per {ip} annullato + feedback registrato")
        else:
            send_alert(f"✅ Ban pending per {ip} ANNULLATO.\n⚠️ Errore registrazione feedback.")
            print(f"[CANCEL_AUTOBAN] ✅ Ban per {ip} annullato (feedback fallito)")
    else:
        send_alert(f"⚠️ Nessun ban pending trovato per {ip}")
        print(f"[CANCEL_AUTOBAN] ⚠️ IP {ip} non trovato nella coda pending")
