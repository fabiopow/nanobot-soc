#!/usr/bin/env python3
import http.server
import socketserver
import json
import logging
import os
import sys
from datetime import datetime

# Aggiungi nanobot al path per importare le funzioni di alert
sys.path.insert(0, '/opt/nanobot')
from modules.telegram_alert import send_alert

PORT = 8888
LOG_FILE = "/opt/nanobot/logs/fake_http_hits.jsonl"

# Configurazione logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

FAKE_HTML = """<!DOCTYPE html>
<html><head><title>Admin Panel - Login</title>
<style>body{font-family:Arial,sans-serif;background:#161b22;color:#c9d1d9;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;}
.form-container{background:#21262d;padding:30px;border-radius:8px;border:1px solid #30363d;width:300px;text-align:center;}
input{width:90%;padding:10px;margin:10px 0;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;}
button{width:100%;padding:10px;background:#238636;color:white;border:none;border-radius:4px;cursor:pointer;font-weight:bold;}
button:hover{background:#2ea043;}</style></head>
<body><div class="form-container">
<h2>🔒 Secure Admin Panel</h2>
<form method="POST" action="/">
<input type="text" name="username" placeholder="Username" required>
<input type="password" name="password" placeholder="Password" required>
<button type="submit">Accedi</button>
</form></div></body></html>"""

class HoneyHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass # Sopprime il log di default di http.server

    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/html; charset=utf-8')
        self.end_headers()
        self.wfile.write(FAKE_HTML.encode('utf-8'))
        self._log_event("GET", "")

    def do_POST(self):
        content_length = int(self.headers.get('Content-Length', 0))
        post_data = self.rfile.read(content_length).decode('utf-8', errors='ignore')
        
        self.send_response(302) # Redirect a se stesso per intrappolare l'attaccante in un loop
        self.send_header('Location', '/')
        self.end_headers()
        self._log_event("POST", post_data)

    def _log_event(self, method, post_data):
        ip = self.client_address[0]
        ua = self.headers.get('User-Agent', 'Unknown')
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Estrai credenziali dal post data (es. username=admin&password=123)
        creds = "N/A"
        if post_data:
            creds = post_data.replace('&', ' | ').replace('username=', 'User: ').replace('password=', 'Pass: ')

        event = {
            "timestamp": timestamp,
            "ip": ip,
            "method": method,
            "user_agent": ua,
            "credentials": creds
        }

        # 1. Salva su file locale
        with open(LOG_FILE, 'a') as f:
            f.write(json.dumps(event) + '\n')

        # 2. Invia Alert Telegram
        msg = (
            f"🍯 **FAKE HTTP HIT**\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"🌐 **IP:** `{ip}`\n"
            f"🕐 **Time:** {timestamp}\n"
            f"🖥️ **UA:** `{ua[:60]}...`\n"
            f"🔑 **Creds:** `{creds}`\n"
            f"💡 **Azione:** `/ban {ip}` | `/intel {ip}`"
        )
        try:
            send_alert(msg)
        except Exception as e:
            logging.error(f"Errore invio Telegram: {e}")

if __name__ == "__main__":
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("", PORT), HoneyHandler) as httpd:
        logging.info(f"🍯 Fake HTTP Server attivo sulla porta {PORT}")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            logging.info("Server spento.")
