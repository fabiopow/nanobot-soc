"""
Pipeline Multi-Target - Orchestratore completo
Combina tutte le pipeline per investigazione SOC autonoma completa
"""
import asyncio
import re
import logging
from typing import Dict, Optional

logger = logging.getLogger(__name__)


def detect_target_type(target: str) -> str:
    """
    Rileva automaticamente il tipo di target:
    - "ip" se è un IPv4 valido
    - "username" se esiste come utente Unix
    - "hostname" altrimenti
    """
    # Pattern IPv4
    ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    if re.match(ip_pattern, target):
        parts = target.split('.')
        if all(0 <= int(p) <= 255 for p in parts):
            return "ip"
    
    # Verifica se è un username Unix
    try:
        import subprocess
        result = subprocess.run(
            ['getent', 'passwd', target],
            capture_output=True,
            text=True,
            timeout=2
        )
        if result.returncode == 0:
            return "username"
    except Exception:
        pass
    
    # Default: hostname
    return "hostname"


async def run_full_pipeline(target: str, force: bool = False) -> Dict[str, any]:
    """
    Esegue la pipeline completa multi-target.
    
    Args:
        target: IP, hostname o username da investigare
        force: ignora cooldown se True
    
    Returns:
        Dizionario con:
        - target_type: tipo rilevato (ip/hostname/username)
        - pipelines: risultati di ogni pipeline
        - narrative: sintesi AI finale
        - correlations: collegamenti cross-pipeline
    """
    # 1. Rileva tipo target
    target_type = detect_target_type(target)
    logger.info(f"[FullPipeline] Target {target} rilevato come: {target_type}")
    
    results = {
        "target_type": target_type,
        "pipelines": {},
        "narrative": None,
        "correlations": {}
    }
    
    # 2. Esegui pipeline pertinenti in sequenza (per evitare overload)
    pipelines_to_run = []
    
    if target_type == "ip":
        from ..pipeline import run_pipeline
        from .baseline_pipeline import run_baseline_pipeline
        pipelines_to_run = [
            ("ip", run_pipeline, target),
            ("baseline", run_baseline_pipeline, target),
        ]
    
    elif target_type == "hostname":
        from .host_pipeline import run_host_pipeline
        from .baseline_pipeline import run_baseline_pipeline
        pipelines_to_run = [
            ("host", run_host_pipeline, target),
            ("baseline", run_baseline_pipeline, target),
        ]
    
    elif target_type == "username":
        from .user_pipeline import run_user_pipeline
        pipelines_to_run = [
            ("user", run_user_pipeline, target),
        ]
    
    # Esegui ogni pipeline
    for pipeline_name, pipeline_func, pipeline_target in pipelines_to_run:
        logger.info(f"[FullPipeline] Eseguo pipeline: {pipeline_name}")
        try:
            pipeline_result = await pipeline_func(pipeline_target)
            results["pipelines"][pipeline_name] = {
                "status": "success",
                "data": pipeline_result
            }
        except Exception as e:
            logger.error(f"[FullPipeline] Errore pipeline {pipeline_name}: {e}", exc_info=True)
            results["pipelines"][pipeline_name] = {
                "status": "error",
                "error": str(e)
            }
    
    # 3. Genera narrative AI finale (se è un IP)
    if target_type == "ip":
        logger.info("[FullPipeline] Genero narrative AI finale...")
        try:
            from nanobot import handle_command
            narrative = await asyncio.wait_for(
                asyncio.to_thread(
                    handle_command,
                    f"/incident ai {target}"
                ),
                timeout=120
            )
            results["narrative"] = narrative
        except Exception as e:
            logger.error(f"[FullPipeline] Errore narrative AI: {e}", exc_info=True)
            results["narrative"] = f"❌ Errore generazione narrative: {str(e)[:200]}"
    
    # 4. Correlazioni cross-pipeline (semplice: estrai IP correlati dai risultati)
    results["correlations"] = extract_correlations(results["pipelines"])
    
    return results


def extract_correlations(pipelines: Dict) -> Dict:
    """
    Estrae correlazioni dai risultati delle pipeline.
    Semplice implementazione: cerca pattern IP/username/hostname nei risultati.
    """
    correlations = {
        "related_ips": set(),
        "related_users": set(),
        "related_hosts": set()
    }
    
    # Pattern per estrarre IP
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    
    # Cerca nei risultati delle pipeline
    for pipeline_name, pipeline_result in pipelines.items():
        if pipeline_result.get("status") != "success":
            continue
        
        data = pipeline_result.get("data", {})
        data_str = str(data)
        
        # Estrai IP
        ips = re.findall(ip_pattern, data_str)
        correlations["related_ips"].update(ips)
    
    # Rimuovi IP privati comuni (localhost, broadcast, ecc.)
    private_ips = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}
    correlations["related_ips"] = list(correlations["related_ips"] - private_ips)
    
    # Limita a 20 elementi per tipo
    correlations["related_ips"] = correlations["related_ips"][:20]
    correlations["related_users"] = list(correlations["related_users"])[:20]
    correlations["related_hosts"] = list(correlations["related_hosts"])[:20]
    
    return correlations
