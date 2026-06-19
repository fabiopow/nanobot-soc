import json
import os
import logging
from telebot import types

def handle_soc_callbacks(bot, call=None):
    """
    Gestore unico per tutti i callback del bot.
    Filtra call.data per smistare la logica.
    """
    data = call.data
    chat_id = call.message.chat.id
    message_id = call.message.message_id

    # --- SEZIONE RECIDIVI ---
    if "recidivi" in data:
        from modules.ban_manager import get_top_offenders, reset_recidivi_db

        if data == "refresh_recidivi":
            text, markup = get_top_offenders(limit=10)
            try:
                bot.edit_message_text(text, chat_id, message_id, reply_markup=markup, parse_mode="Markdown")
                bot.answer_callback_query(call.id, "✅ Report aggiornato")
            except:
                bot.answer_callback_query(call.id, "Nessuna variazione")

        elif data == "ask_reset_recidivi":
            confirm_markup = types.InlineKeyboardMarkup()
            confirm_markup.add(
                types.InlineKeyboardButton("✅ SÌ, CANCELLA TUTTO", callback_data="do_reset_recidivi"),
                types.InlineKeyboardButton("❌ ANNULLA", callback_data="refresh_recidivi")
            )
            warning = "⚠️ **ATTENZIONE: RESET STORICO**\n\nSei sicuro? I ban torneranno a 24h."
            bot.edit_message_text(warning, chat_id, message_id, reply_markup=confirm_markup, parse_mode="Markdown")

        elif data == "do_reset_recidivi":
            if reset_recidivi_db():
                bot.answer_callback_query(call.id, "💥 Database svuotato!")
                bot.edit_message_text("🗑️ **Storico recidivi azzerato.**", chat_id, message_id)

    # --- SEZIONE REPORT BAN ---
    elif "report_ban" in data:
        from modules.soc_manager import get_report_ban

        if data == "refresh_report_ban":
            text, markup = get_report_ban()
            try:
                bot.edit_message_text(text, chat_id, message_id, reply_markup=markup, parse_mode="Markdown")
                bot.answer_callback_query(call.id, "🔄 Report aggiornato")
            except:
                bot.answer_callback_query(call.id)

    # --- SEZIONE SENTINEL XDR ---
    elif data.startswith("sentinel_"):
        from modules.sentinel_engine import sentinel_scan
        from modules.osquery_handler import run_osquery

        if data == "sentinel_refresh":
            bot.answer_callback_query(call.id, "🔄 Riavvio scansione XDR...")
            report, stats = sentinel_scan()
            
            # Rigeneriamo la tastiera (stessa logica del dispatcher principale)
            markup = types.InlineKeyboardMarkup(row_width=2)
            if stats.get("critical", 0) > 0:
                markup.add(
                    types.InlineKeyboardButton("📊 Processi Sospetti", callback_data="sentinel_ps"),
                    types.InlineKeyboardButton("🤖 Analisi AI", callback_data="sentinel_ai_analyze")
                )
            else:
                markup.add(types.InlineKeyboardButton("🔄 Riscansiona", callback_data="sentinel_refresh"))
            
            try:
                bot.edit_message_text(report, chat_id, message_id, reply_markup=markup, parse_mode="Markdown")
            except:
                bot.answer_callback_query(call.id, "Nessun nuovo evento rilevato")

        elif data == "sentinel_ps":
            bot.answer_callback_query(call.id, "📊 Estrazione processi...")
            # Query focalizzata su esecuzioni recenti e path anomali
            query = "SELECT pid, name, path, cmdline FROM processes ORDER BY start_time DESC LIMIT 15;"
            res = run_osquery(query)
            bot.send_message(chat_id, f"📋 **SNAPSHOT PROCESSI ATTIVI**\n\n`{res}`", parse_mode="Markdown")

        elif data == "sentinel_ai_analyze":
            bot.answer_callback_query(call.id, "🧠 Gemini sta analizzando i log...")
            # Utilizziamo il motore narrativo esistente per interpretare il testo dell'alert
            try:
                from modules.narrative_engine import explain_threat
                alert_text = call.message.text
                ai_insight = explain_threat(alert_text)
                bot.send_message(chat_id, f"🤖 **SENTINEL AI INSIGHT**\n\n{ai_insight}", parse_mode="Markdown")
            except Exception as e:
                bot.send_message(chat_id, f"❌ Errore AI Analysis: `{str(e)}`")
