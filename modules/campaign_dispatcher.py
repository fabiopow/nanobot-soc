import traceback

def handle_campaign_commands(cmd, parts, send_message_func):
    """
    Master Dispatcher per tutti i comandi /campaign*
    """
    try:
        # --- 1. /campaigns e /campaigns-adv ---
        if cmd in ["/campaigns", "/campaigns-adv"]:
            from modules.threat_hunting import detect_campaigns_v2
            from modules.campaigns_advanced import build_campaigns_adv_blocks

            raw_data = detect_campaigns_v2()
            result = raw_data[0] if isinstance(raw_data, tuple) else raw_data

            if not result or not isinstance(result, dict):
                return "⚠️ Il motore campagne non ha restituito dati validi."

            blocks = build_campaigns_adv_blocks(result)
            for chunk in blocks:
                send_message_func(chunk)
            return None

        # --- 2. /campaignstory <IP> ---
        elif cmd == "/campaignstory":
            if len(parts) < 2: return "Uso: /campaignstory <IP>"
            from modules.campaign_story import build_campaign_story
            return build_campaign_story(parts[1])

        # --- 3. /campaigndraw <IP> ---
        elif cmd == "/campaigndraw":
            from modules.campaign_graph import build_campaign_graph
            from modules.intelligence_alert_es import load_events_alert_es
            ip_filter = parts[1] if len(parts) == 2 else None
            events = load_events_alert_es(limit=5000)
            return build_campaign_graph(events, ip_filter=ip_filter)

        # --- 4. /campaignmap (HEATMAP GLOBAL) ---
        elif cmd == "/campaignmap":
            # Usiamo heatmap_global che abbiamo trovato nel file col grep
            from modules.campaign_heatmap_enterprise import heatmap_global
            from modules.intelligence_alert_es import load_events_alert_es
            events = load_events_alert_es(limit=5000)
            return heatmap_global(events)

        # --- 5. /campaignmulticomp e /campaigncompare ---
        elif cmd == "/campaignmulticomp":
            from modules.campaign_compare_multi import build_multi_compare
            return build_multi_compare()

        elif cmd == "/campaigncompare":
            if len(parts) < 3: return "Uso: /campaigncompare <IP1> <IP2>"
            from modules.campaign_compare import build_campaign_compare
            return build_campaign_compare(parts[1], parts[2])


        # --- 6. /campaignstory_v2 <IP> ---
        elif cmd == "/campaignstory_v2":
            if len(parts) < 2: return "Uso: /campaignstory_v2 <IP>"
            from modules.campaignstory_engine import build_campaign_story_osint
            return build_campaign_story_osint(parts[1])

        # --- 7. /campaigngraph <IP> ---
        elif cmd == "/campaigngraph":
            if len(parts) < 2: return "Uso: /campaigngraph <IP>"
            from modules.campaigngraph_v2 import build_campaign_graph_v2
            return build_campaign_graph_v2(parts[1])

        # --- 8. /campaignheatmap ---
        elif cmd == "/campaignheatmap":
            from modules.campaign_heatmap_enterprise import heatmap_by_host, heatmap_global
            from modules.intelligence_alert_es import load_events_alert_es
            events = load_events_alert_es(limit=5000)
            # Se viene fornito un IP, mostra heatmap per quell'host, altrimenti globale per host
            if len(parts) >= 2:
                from modules.campaign_heatmap_enterprise import heatmap_for_ip
                return heatmap_for_ip(events, parts[1])
            else:
                return heatmap_by_host(events)

        return "❓ Comando Campaign non riconosciuto o in fase di migrazione."

    except Exception as e:
        # Importiamo la funzione di controllo dal file principale
        from nanobot import is_debug_enabled
        
        print(f"[ERROR] Campaign Dispatcher: {e}")
        traceback.print_exc()

        if is_debug_enabled():
            # Se il DEBUG è ON, mandiamo il Traceback completo su Telegram
            error_details = traceback.format_exc()
            return f"❌ **DEBUG MODE (Campaign)** ❌\n```python\n{error_details}```"
        else:
            # Se il DEBUG è OFF, messaggio pulito
            return f"❌ Errore interno al modulo Campaign: {str(e)}"
