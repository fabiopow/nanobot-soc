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


async def run_full_pipeline(target: str, force: bool = False, enable_fallback: bool = True) -> Dict[str, any]:
    """
    Esegue la pipeline completa multi-target con fallback automatico.

    Args:
        target: IP, hostname o username da investigare
        force: ignora cooldown se True
        enable_fallback: se True, usa fallback (full → run) in caso di errore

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

    # Esegui pipeline in PARALLELO (speedup 2x)
    logger.info(f"[FullPipeline] Eseguo {len(pipelines_to_run)} pipeline in parallelo")
    
    async def run_single_pipeline(pipeline_name, pipeline_func, pipeline_target):
        logger.info(f"[FullPipeline] Avvio pipeline: {pipeline_name}")
        try:
            pipeline_result = await pipeline_func(pipeline_target)
            logger.info(f"[FullPipeline] Completata pipeline: {pipeline_name}")
            return pipeline_name, {
                "status": "success",
                "data": pipeline_result
            }
        except Exception as e:
            logger.error(f"[FullPipeline] Errore pipeline {pipeline_name}: {e}", exc_info=True)
            return pipeline_name, {
                "status": "error",
                "error": str(e)
            }
    
    # Esegui tutte le pipeline in parallelo
    gathered = await asyncio.gather(
        *[run_single_pipeline(name, func, target) for name, func, target in pipelines_to_run]
    )
    
    # Popola results
    for pipeline_name, pipeline_result in gathered:
        results["pipelines"][pipeline_name] = pipeline_result

    # FALLBACK: se tutte le pipeline falliscono, prova approccio base
    if enable_fallback:
        all_failed = all(p.get("status") == "error" for p in results["pipelines"].values())
        
        if all_failed and results["pipelines"]:
            logger.warning(f"[FullPipeline] Tutte le pipeline fallite, attivo fallback base")
            try:
                from nanobot import handle_command
                fallback_result = handle_command(f"/auto_investigate run {target} force")
                results["pipelines"]["fallback_run"] = {
                    "status": "success",
                    "data": {"message": fallback_result},
                    "note": "Fallback automatico: full → run"
                }
                logger.info(f"[FullPipeline] Fallback eseguito con successo")
            except Exception as fallback_err:
                logger.error(f"[FullPipeline] Anche il fallback è fallito: {fallback_err}")
                results["pipelines"]["fallback_run"] = {
                    "status": "error",
                    "error": str(fallback_err)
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
    Estrae correlazioni cross-pipeline dai risultati.
    Attualmente estrae solo IP correlati dai risultati delle pipeline.
    """
    correlations = {
        "correlated_ips": [],
        "related_targets": [],
        "timeline": []
    }

    for pipeline_name, pipeline_data in pipelines.items():
        if pipeline_data.get("status") != "success":
            continue

        data = pipeline_data.get("data", {})
        
        # Cerca IP correlati nei risultati
        if isinstance(data, dict):
            # Cerca in vari campi comuni
            for field in ["correlated_ips", "related_ips", "ips", "targets"]:
                if field in data and isinstance(data[field], list):
                    correlations["correlated_ips"].extend(data[field])

    # Rimuovi duplicati
    correlations["correlated_ips"] = list(set(correlations["correlated_ips"]))

    return correlations
