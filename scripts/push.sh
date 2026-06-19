#!/bin/bash
# ============================================================================
# Nanobot Push Tool - One-click push con webhook auto-deploy
# ============================================================================

cd /opt/nanobot

echo ""
echo "=== 🚀 NANOBOT PUSH TOOL ==="
echo ""

# Colori
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# 1. Mostra modifiche
echo -e "${BLUE}🔍 Modifiche rilevate:${NC}"
git status --short

if [ -z "$(git status --porcelain)" ]; then
    echo ""
    echo -e "${YELLOW}ℹ️  Nessuna modifica da pushare.${NC}"
    exit 0
fi

echo ""

# 2. Mostra statistiche
CHANGED_FILES=$(git status --short | wc -l)
echo -e "${BLUE}📊 Statistiche:${NC}"
echo "   File modificati: $CHANGED_FILES"
echo ""

# 3. Chiedi conferma
read -p "$(echo -e ${YELLOW}✏️  Inserisci messaggio commit \(o 'q' per annullare\): ${NC})" msg

if [ "$msg" = "q" ] || [ "$msg" = "Q" ]; then
    echo -e "${RED}❌ Annullato.${NC}"
    exit 0
fi

if [ -z "$msg" ]; then
    echo -e "${RED}❌ Messaggio commit vuoto. Annullato.${NC}"
    exit 1
fi

echo ""
echo -e "${BLUE}⏳ Eseguo commit e push...${NC}"
echo ""

# 4. Commit + push
git add -A

if git commit -m "$msg" > /dev/null 2>&1; then
    echo -e "${GREEN}✅ Commit creato: $msg${NC}"
else
    echo -e "${RED}❌ Errore durante il commit${NC}"
    exit 1
fi

if git push > /dev/null 2>&1; then
    echo -e "${GREEN}✅ Push completato su Gitea${NC}"
else
    echo -e "${RED}❌ Errore durante il push${NC}"
    exit 1
fi

echo ""
echo -e "${GREEN}🎉 Push completato con successo!${NC}"
echo ""
echo -e "${BLUE}⚙️  Il webhook sta eseguendo il deploy automatico...${NC}"
echo -e "${BLUE}📄 Monitora i log: tail -f /opt/nanobot/logs/webhook_deploy.log${NC}"
echo ""

# 5. Mostra ultimi commit
echo -e "${BLUE}📝 Ultimi 3 commit:${NC}"
git log --oneline -3

echo ""
