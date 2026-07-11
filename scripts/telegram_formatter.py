#!/usr/bin/env python3
import sys
import re
import html

# Legge tutto il changelog da stdin
changelog = sys.stdin.read()

output = []
skip_code = False

for line in changelog.splitlines():

    # Rimuove blocchi di codice ```python ... ```
    if line.strip().startswith("```"):
        skip_code = not skip_code
        continue
    if skip_code:
        continue

    # Rimuove separatori markdown
    if line.strip() == "---":
        continue

    # Gestione tabelle markdown
    if line.startswith("|"):
        # Salta intestazioni e separatori
        if "Status" in line or "---" in line:
            continue

        cells = [c.strip() for c in line.split("|") if c.strip()]
        if len(cells) >= 2:
            # Rimuove backticks e caratteri HTML per sicurezza
            file_clean = cells[1].replace("`", "").replace("<", "").replace(">", "")
            line = f"• {cells[0]} {file_clean}"
        else:
            continue

    # Evita doppie righe vuote
    if not line.strip():
        if output and output[-1] == "":
            continue

    # Bold markdown → HTML Telegram
    line = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", line)

    # Link markdown → HTML Telegram
    line = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', line)

    # Liste markdown → bullet Telegram
    if line.startswith("- "):
        line = "• " + line[2:]

    # Escape HTML per sicurezza
    line = html.escape(line, quote=False)

    # Reintroduce i tag HTML che abbiamo generato
    # Ordine importante: sostituire i tag COMPLETI prima della sostituzione
    # generica di &gt; in >, altrimenti &lt;/a&gt; si rompe in &lt;/a>
    line = line.replace("&lt;b&gt;", "<b>").replace("&lt;/b&gt;", "</b>")
    line = line.replace("&lt;/a&gt;", "</a>")
    line = line.replace("&lt;a href=", "<a href=").replace("&gt;", ">")

    output.append(line)

print("\n".join(output).strip())
