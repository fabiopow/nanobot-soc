import traceback

def handle_timeline_commands(cmd, parts, send_message_func):
    """
    Dispatcher per i comandi /timeline e /timelinew
    Allineato a timelinew.py (Handler Centrale)
    """
    try:
        if len(parts) < 2:
            return "⚠️ Uso: `/timeline IP` o `/timelinew IP [mode]`"

        target_ip = parts[1]
        mode = parts[2].lower() if len(parts) > 2 else "standard"

        # Carichiamo gli eventi (necessari per quasi tutti i comandi timeline)
        from modules.intelligence import load_events
        events = load_events()

        # --- 1. /timeline (Semplice) ---
        if cmd == "/timeline":
            try:
                from modules.timeline import build_timeline_base
                return build_timeline_base(target_ip)
            except ImportError:
                # Fallback su handler timelinew se timeline.py non ha la funzione base
                from modules.timelinew import timelinew_handler
                return timelinew_handler(target_ip, "compact", events)

        # --- 2. /timelinew (Avanzata/Enterprise) ---
        elif cmd == "/timelinew":
            from modules.timelinew import timelinew_handler
            
            # Passiamo il comando al timelinew_handler (story, correlate, pivot, compact, mitre)
            response = timelinew_handler(target_ip, mode, events)
            
            if isinstance(response, list):
                for msg in response:
                    send_message_func(msg)
                return None
            
            return response

        return "❓ Comando Timeline non riconosciuto."

    except Exception as e:
        # IMPLEMENTAZIONE DEBUG SMART
        from nanobot import is_debug_enabled
        
        print(f"[ERROR] Timeline Dispatcher: {e}")
        traceback.print_exc()

        if is_debug_enabled():
            error_details = traceback.format_exc()
            return f"❌ **DEBUG MODE (Timeline)** ❌\n```python\n{error_details}```"
        else:
            return f"❌ Errore nel modulo Timeline: {str(e)}"
