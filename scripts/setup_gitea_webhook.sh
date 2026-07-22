#!/bin/bash
[ -f /opt/nanobot/config/secrets.env ] && source /opt/nanobot/config/secrets.env
# Configura webhook su Gitea per auto-deploy

GITEA_URL="http://192.168.1.195:3000"
REPO="fabiopow/nanobot"
WEBHOOK_SECRET="${WEBHOOK_SECRET}"
WEBHOOK_URL="http://192.168.1.155:9000/webhook/deploy"

echo "🔧 Configurazione webhook su Gitea..."
echo ""
echo "Repository: $REPO"
echo "Webhook URL: $WEBHOOK_URL"
echo "Secret: $WEBHOOK_SECRET"
echo ""

# Crea webhook via API
curl -X POST \
  -u "${GITEA_USER}:${GITEA_PASS}" \
  -H "Content-Type: application/json" \
  -d "{
    \"type\": \"gitea\",
    \"config\": {
      \"url\": \"$WEBHOOK_URL\",
      \"content_type\": \"json\",
      \"secret\": \"$WEBHOOK_SECRET\"
    },
    \"events\": [\"push\"],
    \"active\": true
  }" \
  "$GITEA_URL/api/v1/repos/$REPO/hooks"

echo ""
echo "✅ Webhook configurato!"
echo ""
echo "📋 Prossimi step:"
echo "1. Apri firewall sulla porta 9000 (se necessario)"
echo "2. Testa facendo un commit + push"
echo "3. Controlla i log: tail -f /opt/nanobot/logs/webhook_deploy.log"
