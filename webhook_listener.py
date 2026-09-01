#!/usr/bin/env python3
"""
Webhook Listener per Nanobot SOC
Riceve webhook da Gitea e fa git pull + restart servizi
"""

import os
import sys
import json
import hmac
import hashlib
import subprocess
import logging
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
import uvicorn

# Configurazione
import os
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "insecure-fallback-change-me")
NANOBOT_DIR = "/opt/nanobot"
LOG_FILE = "/opt/nanobot/logs/webhook_deploy.log"
SERVICES = [
    "nanobot-bot.service",
    "nanobot-web.service",
    "nanobot-xdr.service",
    "nanobot-worker.service"
]

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

app = FastAPI(title="Nanobot Webhook Listener")


def verify_signature(payload_body: bytes, signature: str, secret: str) -> bool:
    """Verifica HMAC-SHA256 signature del webhook"""
    if not signature:
        return False
    
    expected_signature = 'sha256=' + hmac.new(
        secret.encode('utf-8'),
        payload_body,
        hashlib.sha256
    ).hexdigest()
    
    return hmac.compare_digest(expected_signature, signature)


def run_command(cmd: str, cwd: str = None) -> tuple:
    """Esegue comando shell e ritorna (success, output)"""
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=30
        )
        return result.returncode == 0, result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return False, "Command timeout"
    except Exception as e:
        return False, str(e)


@app.post("/webhook/deploy")
async def deploy_webhook(request: Request):
    """Endpoint webhook per deploy automatico"""
    
    # Verifica signature
    signature = request.headers.get('X-Gitea-Signature', '')
    payload_body = await request.body()
    
    if not verify_signature(payload_body, signature, WEBHOOK_SECRET):
        logger.warning("❌ Webhook signature invalida")
        raise HTTPException(status_code=403, detail="Invalid signature")
    
    logger.info("✅ Webhook ricevuto e validato")
    
    # Parse payload
    try:
        payload = await request.json()
        repo_name = payload.get('repository', {}).get('name', 'unknown')
        pusher = payload.get('pusher', {}).get('login', 'unknown')
        commits_count = len(payload.get('commits', []))
        
        logger.info(f"📦 Repository: {repo_name}")
        logger.info(f"👤 Pusher: {pusher}")
        logger.info(f"📝 Commits: {commits_count}")
        
    except Exception as e:
        logger.error(f"❌ Errore parsing payload: {e}")
        raise HTTPException(status_code=400, detail="Invalid payload")
    
    # Git pull
    logger.info("🔄 Eseguo git pull...")
    success, output = run_command("git pull origin master", cwd=NANOBOT_DIR)
    
    if not success:
        logger.error(f"❌ Git pull fallito: {output}")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "message": "Git pull failed", "details": output}
        )
    
    logger.info(f"✅ Git pull completato")
    
    # Restart servizi
    logger.info("🔄 Riavvio servizi...")
    restart_results = []
    
    for service in SERVICES:
        success, output = run_command(f"sudo systemctl restart {service}")
        status = "✅" if success else "❌"
        logger.info(f"{status} {service}: {'OK' if success else 'FAILED'}")
        restart_results.append({
            "service": service,
            "success": success,
            "output": output[:200]  # Truncate long output
        })
    
    # Verifica servizi attivi
    logger.info("🔍 Verifica stato servizi...")
    success, output = run_command(
        "systemctl is-active " + " ".join(SERVICES)
    )
    
    active_count = output.strip().split('\n').count('active')
    logger.info(f"✅ {active_count}/{len(SERVICES)} servizi attivi")
    
    # Test rapido dashboard
    logger.info("🧪 Test dashboard...")
    success, output = run_command(
        "curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/ --connect-timeout 5"
    )
    
    if success and '200' in output:
        logger.info("✅ Dashboard accessibile")
    else:
        logger.warning(f"⚠️ Dashboard non accessibile: {output}")
    
    # Risposta
    response = {
        "status": "success",
        "message": "Deploy completato",
        "repository": repo_name,
        "pusher": pusher,
        "commits": commits_count,
        "services_restarted": len(SERVICES),
        "services_active": active_count
    }
    
    logger.info(f"🎉 Deploy completato: {json.dumps(response)}")
    
    return JSONResponse(content=response)


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "webhook-listener"}


if __name__ == "__main__":
    logger.info("🚀 Avvio Webhook Listener su porta 9000")
    uvicorn.run(app, host="0.0.0.0", port=9000, log_level="info")
