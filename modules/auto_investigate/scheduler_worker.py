"""
Worker thread per esecuzione schedulazioni automatiche
Gira in background e controlla ogni 60 secondi
FIX v2: anti-loop + timezone guard
"""
import threading
import time
import logging
from datetime import datetime, timedelta
from typing import Optional, List

logger = logging.getLogger(__name__)

# Guard anti-loop: se eseguito < 60 min fa, skip (previene rate limit TG)
MIN_INTERVAL_MINUTES = 60


class SchedulerWorker:
    """Thread dedicato per esecuzione investigazioni schedulate"""

    def __init__(self):
        self.thread: Optional[threading.Thread] = None
        self.running = False
        self.check_interval = 60  # secondi

    def start(self):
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
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)
        logger.info("[SchedulerWorker] Fermato")

    def _worker_loop(self):
        logger.info("[SchedulerWorker] Loop avviato")

        while self.running:
            try:
                self._check_and_execute()
                logger.debug(f"[SchedulerWorker] Heartbeat OK (next check in {self.check_interval}s)")
            except Exception as e:
                logger.error(f"[SchedulerWorker] Errore nel loop: {e}", exc_info=True)

            time.sleep(self.check_interval)

        logger.info("[SchedulerWorker] Loop terminato")

    def _is_too_recent(self, schedule: dict) -> bool:
        """Guard anti-loop: se last_run < 60 min fa, non eseguire"""
        last_run = schedule.get("last_run")
        if not last_run:
            return False
        try:
            last_dt = datetime.fromisoformat(last_run)
            # Se naive, assumi timezone locale
            if last_dt.tzinfo is None:
                now = datetime.now()
            else:
                from datetime import timezone
                now = datetime.now().astimezone()
            if (now - last_dt) < timedelta(minutes=MIN_INTERVAL_MINUTES):
                return True
        except Exception:
            pass
        return False

    def _check_and_execute(self):
        """Controlla schedulazioni dovute ed esegue"""
        from .schedule import get_due_schedules, update_next_run
        from .store import is_enabled

        if not is_enabled():
            logger.debug("[SchedulerWorker] Auto-investigate OFF, skip")
            return

        due_schedules = get_due_schedules()

        if not due_schedules:
            return

        logger.info(f"[SchedulerWorker] Trovate {len(due_schedules)} schedulazioni dovute")

        for schedule in due_schedules:
            # ===== GUARD ANTI-LOOP =====
            if self._is_too_recent(schedule):
                logger.warning(
                    f"[SchedulerWorker] SKIP {schedule['id']}: eseguito < {MIN_INTERVAL_MINUTES} min fa "
                    f"(previene loop Telegram). Forzo update next_run."
                )
                try:
                    update_next_run(
                        schedule["id"],
                        schedule["frequency"],
                        schedule["time"]
                    )
                except Exception as e:
                    logger.error(f"[SchedulerWorker] Errore update_next_run forzato: {e}")
                continue

            try:
                self._execute_schedule(schedule)
                error_msg = None
            except Exception as e:
                logger.error(f"[SchedulerWorker] Errore esecuzione {schedule['id']}: {e}", exc_info=True)
                error_msg = str(e)[:500]
                try:
                    from .schedule import update_last_error
                    update_last_error(schedule["id"], error_msg)
                except Exception:
                    pass
            finally:
                # ===== FIX CRITICO: update_next_run SEMPRE chiamato =====
                # Previene loop infinito anche se execute fallisce
                try:
                    update_next_run(
                        schedule["id"],
                        schedule["frequency"],
                        schedule["time"]
                    )
                    logger.info(f"[SchedulerWorker] next_run aggiornato per {schedule['id']}")
                except Exception as e:
                    logger.error(f"[SchedulerWorker] Errore CRITICO update_next_run: {e}", exc_info=True)

    def _expand_auto_discovery(self, schedule: dict) -> List[str]:
        """DISABILITATO - causa loop TG"""
        logger.warning("[SchedulerWorker] Auto-discovery DISABILITATA")
        return []

    def _execute_schedule(self, schedule: dict):
        from nanobot import handle_command, send_message, get_telegram_chat_id

        # Dispatch speciale per auto_safe (target=auto_safe, pipeline=auto_safe)
        if schedule.get("pipeline") == "auto_safe" or schedule.get("target") == "auto_safe":
            logger.info(f"[SchedulerWorker] Esecuzione auto-discovery safe (sched_auto_safe)")
            try:
                from modules.auto_investigate.auto_discovery_safe import run_safe_discovery
                result = run_safe_discovery()
                logger.info(f"[SchedulerWorker] Auto-discovery safe completato: {result}")
                return
            except Exception as e:
                logger.error(f"[SchedulerWorker] Errore auto-discovery safe: {e}")
                return



        schedule_id = schedule["id"]
        target = schedule["target"]
        pipeline = schedule["pipeline"]
        auto_discovery = False  # FORCED DISABLED - causa loop TG; _original = schedule.get("auto_discovery", False)

        if auto_discovery:
            targets = self._expand_auto_discovery(schedule)
            if not targets:
                return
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
            for ip_target in targets:
                self._execute_single_investigation(schedule_id, ip_target, pipeline)
            return

        self._execute_single_investigation(schedule_id, target, pipeline)

    def _execute_single_investigation(self, schedule_id: str, target: str, pipeline: str):
        from nanobot import handle_command, send_message, get_telegram_chat_id

        logger.info(f"[SchedulerWorker] Esecuzione {schedule_id}: {pipeline} su {target}")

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
        else:
            cmd = f"/auto_investigate full {target} force"

        try:
            result = handle_command(cmd)
            error_msg = None
        except Exception as e:
            logger.error(f"[SchedulerWorker] Errore pipeline: {e}", exc_info=True)
            result = f"❌ Errore esecuzione: {str(e)[:200]}"
            error_msg = str(e)[:500]

        from .schedule import update_last_error
        update_last_error(schedule_id, error_msg)

        try:
            chat_id = int(get_telegram_chat_id())
            if chat_id:
                send_message(
                    chat_id,
                    f"✅ **Investigazione schedulata completata**\n"
                    f"• Target: `{target}`\n"
                    f"• Pipeline: `{pipeline}`\n"
                    f"• ID: `{schedule_id}`\n\n"
                    f"{result[:500]}"
                )
        except Exception as e:
            logger.warning(f"[SchedulerWorker] Impossibile inviare notifica completamento: {e}")

        logger.info(f"[SchedulerWorker] Completata schedulazione {schedule_id}")


_scheduler_worker: Optional[SchedulerWorker] = None


def get_scheduler_worker() -> SchedulerWorker:
    global _scheduler_worker
    if _scheduler_worker is None:
        _scheduler_worker = SchedulerWorker()
    return _scheduler_worker


def start_scheduler():
    worker = get_scheduler_worker()
    worker.start()


def stop_scheduler():
    worker = get_scheduler_worker()
    worker.stop()
