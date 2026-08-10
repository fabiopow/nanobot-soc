"""
Worker thread per esecuzione schedulazioni automatiche
Gira in background e controlla ogni 60 secondi
"""
import threading
import time
import logging
from datetime import datetime
from typing import Optional, List

logger = logging.getLogger(__name__)


class SchedulerWorker:
    """Thread dedicato per esecuzione investigazioni schedulate"""
    
    def __init__(self):
        self.thread: Optional[threading.Thread] = None
        self.running = False
        self.check_interval = 60  # secondi
    
    def start(self):
        """Avvia il worker thread"""
        if self.thread and self.thread.is_alive():
            logger.warning("[SchedulerWorker] Già in esecuzione")
            return
        
        self.running = True
        self.thread = threading.Thread(
            target=self._worker_loop,
            daemon=True,
            name="ScheduleWorker"
        )
        self.thread.start()
        logger.info("[SchedulerWorker] Avviato")
    
    def stop(self):
        """Ferma il worker thread"""
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)
        logger.info("[SchedulerWorker] Fermato")
    
    def _worker_loop(self):
        """Loop principale del worker"""
        logger.info("[SchedulerWorker] Loop avviato")
        
        while self.running:
            try:
                self._check_and_execute()
                logger.debug(f"[SchedulerWorker] Heartbeat OK (next check in {self.check_interval}s)")
            except Exception as e:
                logger.error(f"[SchedulerWorker] Errore nel loop: {e}", exc_info=True)
            
            # Attendi prima del prossimo check
            time.sleep(self.check_interval)
        
        logger.info("[SchedulerWorker] Loop terminato")
    
    def _check_and_execute(self):
        """Controlla schedulazioni dovute ed esegue"""
        from .schedule import get_due_schedules, update_next_run
        from .store import is_enabled
        
        # Se auto-investigate è disabilitato, skip schedulazioni
        if not is_enabled():
            logger.debug("[SchedulerWorker] Auto-investigate OFF, skip schedulazioni")
            return
        
        due_schedules = get_due_schedules()
        
        if not due_schedules:
            return
        
        logger.info(f"[SchedulerWorker] Trovate {len(due_schedules)} schedulazioni dovute")
        
        for schedule in due_schedules:
            try:
                self._execute_schedule(schedule)
                
                # Aggiorna next_run
                update_next_run(
                    schedule["id"],
                    schedule["frequency"],
                    schedule["time"]
                )
            
            except Exception as e:
                logger.error(f"[SchedulerWorker] Errore esecuzione {schedule['id']}: {e}", exc_info=True)
    
    def _expand_auto_discovery(self, schedule: dict) -> List[str]:
        """Espande target auto-discovery in lista di IP"""
        try:
            from .auto_discovery import get_active_ips
            
            # Estrai IP attivi
            active_ips = get_active_ips(
                lookback_hours=24,
                max_targets=20,
                exclude_whitelist=True
            )
            
            if not active_ips:
                logger.warning("[SchedulerWorker] Auto-discovery: nessun IP attivo trovato")
                return []
            
            ip_list = [entry["ip"] for entry in active_ips]
            logger.info(f"[SchedulerWorker] Auto-discovery: {len(ip_list)} IP da investigare")
            return ip_list
        
        except Exception as e:
            logger.error(f"[SchedulerWorker] Errore auto-discovery: {e}", exc_info=True)
            return []

    def _execute_schedule(self, schedule: dict):
        """Esegue investigazione per una schedulazione"""
        from nanobot import handle_command, send_message, get_telegram_chat_id
        
        schedule_id = schedule["id"]
        target = schedule["target"]
        pipeline = schedule["pipeline"]
        auto_discovery = schedule.get("auto_discovery", False)
        
        # Espandi auto-discovery se necessario
        if auto_discovery:
            targets = self._expand_auto_discovery(schedule)
            if not targets:
                return
            
            # Notifica inizio auto-discovery
            try:
                chat_id = int(get_telegram_chat_id())
                if chat_id:
                    send_message(
                        chat_id,
                        f"🔍 **Auto-Discovery avviata**\n"
                        f"• Schedulazione: `{schedule_id}`\n"
                        f"• IP da investigare: {len(targets)}\n"
                        f"• Pipeline: `{pipeline}`"
                    )
            except Exception:
                pass
            
            # Esegui su ogni IP
            for ip_target in targets:
                self._execute_single_investigation(schedule_id, ip_target, pipeline)
            
            return
        
        # Esecuzione singola (target specifico)
        self._execute_single_investigation(schedule_id, target, pipeline)

    def _execute_single_investigation(self, schedule_id: str, target: str, pipeline: str):
        """Esegue una singola investigazione"""
        from nanobot import handle_command, send_message, get_telegram_chat_id
        
        logger.info(f"[SchedulerWorker] Esecuzione schedulazione {schedule_id}: {pipeline} su {target}")
        
        # Notifica inizio
        try:
            chat_id = int(get_telegram_chat_id())
            if chat_id:
                send_message(
                    chat_id,
                    f"⏰ **Investigazione schedulata avviata**\n"
                    f"• Target: `{target}`\n"
                    f"• Pipeline: `{pipeline}`\n"
                    f"• ID: `{schedule_id}`"
                )
        except Exception as e:
            logger.warning(f"[SchedulerWorker] Impossibile inviare notifica inizio: {e}")
        
        # Costruisci comando
        if pipeline == "run":
            cmd = f"/auto_investigate run {target} force"
        elif pipeline == "host":
            cmd = f"/auto_investigate host {target} force"
        elif pipeline == "user":
            cmd = f"/auto_investigate user {target} force"
        elif pipeline == "campaign":
            cmd = f"/auto_investigate campaign {target} force"
        elif pipeline == "baseline":
            cmd = f"/auto_investigate baseline {target} force"
        else:  # full (default)
            cmd = f"/auto_investigate full {target} force"
        
        # Esegui investigazione
        try:
            result = handle_command(cmd)
            error_msg = None
        except Exception as e:
            logger.error(f"[SchedulerWorker] Errore esecuzione pipeline: {e}", exc_info=True)
            result = f"❌ Errore esecuzione: {str(e)[:200]}"
            error_msg = str(e)[:500]
        
        # Aggiorna last_error nella schedulazione
        from .schedule import update_last_error
        update_last_error(schedule_id, error_msg)
        
        # Notifica completamento
        try:
            chat_id = int(get_telegram_chat_id())
            if chat_id:
                send_message(
                    chat_id,
                    f"✅ **Investigazione schedulata completata**\n"
                    f"• Target: `{target}`\n"
                    f"• Pipeline: `{pipeline}`\n"
                    f"• ID: `{schedule_id}`\n\n"
                    f"{result[:500]}"  # Limita a 500 caratteri
                )
        except Exception as e:
            logger.warning(f"[SchedulerWorker] Impossibile inviare notifica completamento: {e}")
        
        logger.info(f"[SchedulerWorker] Completata schedulazione {schedule_id}")


# Istanza globale del worker
_scheduler_worker: Optional[SchedulerWorker] = None


def get_scheduler_worker() -> SchedulerWorker:
    """Ritorna istanza globale del worker (singleton)"""
    global _scheduler_worker
    if _scheduler_worker is None:
        _scheduler_worker = SchedulerWorker()
    return _scheduler_worker


def start_scheduler():
    """Avvia il scheduler worker"""
    worker = get_scheduler_worker()
    worker.start()


def stop_scheduler():
    """Ferma il scheduler worker"""
    worker = get_scheduler_worker()
    worker.stop()
