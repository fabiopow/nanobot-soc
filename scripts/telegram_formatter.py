#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import requests
import html
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.secret_loader import get_telegram_token, get_telegram_chat_id


# ============================================================
#  ESCAPE HTML PER TELEGRAM
# ============================================================
def tg_escape(text: str) -> str:
    if text is None:
        return ""
    return html.escape(text)


# ============================================================
#  INVIO MESSAGGI TELEGRAM
# ============================================================
def tg_send(message: str):
    """Invia messaggi Telegram in HTML."""
    token = get_telegram_token()
    chat_id = get_telegram_chat_id()

    if not token or not chat_id:
        print("[ERROR] Telegram token o chat_id mancanti")
        return False

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "HTML",
        "disable_web_page_preview": False
    }

    try:
        r = requests.post(url, json=payload, timeout=10)
        if r.status_code != 200:
            print(f"[ERROR] Telegram API error: {r.text}")
            return False
        return True
    except Exception as e:
        print(f"[ERROR] Telegram exception: {e}")
        return False


# ============================================================
#  MESSAGGIO INIZIALE
# ============================================================
def tg_release_start(version: str):
    """Messaggio iniziale: creazione release in corso."""
    msg = (
        f"🚀 <b>Creazione release in corso…</b>\n"
        f"Versione: <code>{tg_escape(version)}</code>\n"
        f"Attendere qualche secondo…"
    )
    tg_send(msg)


# ============================================================
#  CHANGELOG DETTAGLIATO
# ============================================================
def tg_release_changelog(version: str, commits: list):
    """Invia changelog dettagliato."""
    if not commits:
        msg = (
            f"📄 <b>Changelog v{tg_escape(version)}</b>\n"
            f"Nessun nuovo commit rispetto alla versione precedente."
        )
        tg_send(msg)
        return

    msg = f"📄 <b>Changelog v{tg_escape(version)}</b>\n\n"

    for c in commits:
        sha = tg_escape(c.get("sha", ""))
        author = tg_escape(c.get("author", ""))
        message = tg_escape(c.get("message", ""))
        msg += f"• <b>{message}</b>\n"
        msg += f"  <i>{author}</i> — <code>{sha}</code>\n\n"

    tg_send(msg)


# ============================================================
#  MESSAGGIO FINALE
# ============================================================
def tg_release_done(version: str, release_url: str, asset_url: str):
    """Messaggio finale: release completata."""
    msg = (
        f"🎉 <b>Nuova Release Nanobot SOC v{tg_escape(version)}</b>\n\n"
        f"⬇️ <b>Download Release:</b> <a href=\"{tg_escape(release_url)}\">Release v{tg_escape(version)}</a>\n"
        f"⬇️ <b>Download Asset:</b> <a href=\"{tg_escape(asset_url)}\">Pacchetto</a>\n\n"
        f"🤖 Rilasciato automaticamente da <code>nanobot-release</code>"
    )
    tg_send(msg)

def tg_file_changes(version: str, file_changes: list):
    """Invia elenco file modificati."""
    if not file_changes:
        tg_send(f"📁 Nessun file modificato in v{tg_escape(version)}")
        return

    msg = f"📁 <b>File modificati in v{tg_escape(version)}</b>\n\n"

    for status, file in file_changes:
        icon = {
            "A": "🆕",
            "M": "✏️",
            "D": "🗑️",
            "R": "🔄"
        }.get(status, "📄")

        msg += f"{icon} <code>{status}</code> — <i>{tg_escape(file)}</i>\n"

    tg_send(msg)

def tg_file_diff(version: str, diffs: dict):
    """Invia diff per file modificati."""
    if not diffs:
        tg_send(f"📄 Nessun diff disponibile per v{tg_escape(version)}")
        return

    for file, diff in diffs.items():
        msg = (
            f"📝 <b>Diff: {tg_escape(file)}</b>\n"
            f"<pre>{tg_escape(diff)}</pre>"
        )
        tg_send(msg)
