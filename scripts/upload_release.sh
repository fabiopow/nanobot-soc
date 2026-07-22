#!/bin/bash
# Upload pacchetto su Gitea Release

GITEA="http://192.168.1.195:3000"
REPO="fabiopow/nanobot"
AUTH="${GITEA_USER}:${GITEA_PASS}"

# Il pacchetto da uploadare (l'ultimo creato in /opt/nanobot/dist/)
FILE=$(ls -t /opt/nanobot/dist/*.tar.gz 2>/dev/null | head -1)

if [ -z "$FILE" ]; then
    echo "❌ Nessun pacchetto trovato in /opt/nanobot/dist/"
    echo "   Esegui prima: /opt/nanobot/scripts/build_package.sh"
    exit 1
fi

NOME=$(basename "$FILE")
TAG="v$(date +%Y.%m.%d)"

echo "📤 Upload su Gitea..."
echo "   File: $NOME"
echo "   Tag:  $TAG"
echo ""

# 1. Creo la Release su Gitea
echo "🏷️  Creo Release..."
RESP=$(curl -s -X POST -u "$AUTH" \
    -H "Content-Type: application/json" \
    -d "{\"tag_name\":\"$TAG\",\"name\":\"Nanobot SOC $TAG\",\"body\":\"Release del $(date '+%d/%m/%Y %H:%M')\",\"draft\":false,\"prerelease\":false}" \
    "$GITEA/api/v1/repos/$REPO/releases")

ID=$(echo "$RESP" | python3 -c "import sys,json; print(json.load(sys.stdin).get('id',''))" 2>/dev/null)

if [ -z "$ID" ]; then
    echo "⚠️  Release già esistente per oggi, provo a riutilizzarla..."
    ID=$(curl -s -u "$AUTH" "$GITEA/api/v1/repos/$REPO/releases" | python3 -c "import sys,json; print(json.load(sys.stdin)[0]['id'])" 2>/dev/null)
fi

if [ -z "$ID" ]; then
    echo "❌ Errore creazione Release"
    exit 1
fi

echo "   ✅ Release ID: $ID"

# 2. Upload del file
echo "📦 Upload file..."
curl -s -X POST -u "$AUTH" \
    -H "Content-Type: application/octet-stream" \
    --data-binary @"$FILE" \
    "$GITEA/api/v1/repos/$REPO/releases/$ID/assets?name=$NOME" > /dev/null

echo ""
echo "✅ Completato!"
echo ""
echo "🌐 Apri nel browser:"
echo "   $GITEA/$REPO/releases"
echo ""
echo "👉 Troverai il pulsante Download!"
