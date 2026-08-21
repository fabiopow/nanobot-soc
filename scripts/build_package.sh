#!/bin/bash
cd /opt/nanobot
VERSIONE=$(date +%Y%m%d_%H%M%S)
NOME="nanobot-soc-$VERSIONE"
BUILD="/tmp/$NOME"

echo "📦 Creo pacchetto: $NOME.tar.gz"
echo ""

# Pulisco e creo cartella temporanea
rm -rf "$BUILD"
mkdir -p "$BUILD/$NOME"

# Copio tutto il progetto
cp -r modules scripts web tests config data "$BUILD/$NOME/" 2>/dev/null
cp *.py *.yaml *.json *.md *.sh *.txt *.xml 2>/dev/null "$BUILD/$NOME/" || true

# Tolgo i segreti (non devono finire nel pacchetto)
cd "$BUILD/$NOME"
rm -f config/secrets.env config/secrets.env.* config/api_keys.json config/api_keys.json.* nanobot_config.yaml
rm -f *.db *.log *.pyc
rm -rf __pycache__ dist backup backups logs cache

# Creo un file INSTALL.txt con istruzioni rapide
cat > INSTALL.txt << 'INSTALLEOF'
=== NANOBOT SOC - INSTALLAZIONE ===

1. Estrai e copia in /opt:
   sudo cp -r . /opt/nanobot
   sudo chown -R nanobot:nanobot /opt/nanobot

2. Configura i segreti:
   cp config/secrets.env.example config/secrets.env
   cp config/api_keys.json.example config/api_keys.json
   cp nanobot_config.yaml.example nanobot_config.yaml
   nano config/secrets.env

3. Avvia i servizi:
   sudo systemctl start nanobot-bot.service
   sudo systemctl start nanobot-web.service
   sudo systemctl start nanobot-worker.service
   sudo systemctl start nanobot-sniffer.service
   sudo systemctl start nanobot-webhook.service
   sudo systemctl start nanobot-xdr.service
   sudo systemctl start nanobot-detection.service
   sudo systemctl start nanobot-ja3-enricher.timer
   sudo systemctl start nanobot-uba.timer
   sudo systemctl start nanobot-auto-hunter.timer
INSTALLEOF

# Comprimi
cd /tmp
tar -czf "/opt/nanobot/dist/$NOME.tar.gz" "$NOME"

# Mostra risultato
echo "✅ Pacchetto creato!"
ls -lh "/opt/nanobot/dist/$NOME.tar.gz"
echo ""
echo "📍 File: /opt/nanobot/dist/$NOME.tar.gz"

# Pulizia
rm -rf "$BUILD"
