# /opt/nanobot/modules/atop_handler.py
import subprocess
import logging
import shutil
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)

class AtopHandler:
    """
    Modulo SOC-grade per analisi real-time dei processi attivi.
    Versione 3.3 - Stabilizzata con doppio campionamento e filtraggio rumore.
    """

    def __init__(self):
        self.atop_bin = shutil.which("atop")
        self.cpu_spike_threshold = 50.0
        self.mem_spike_threshold_mb = 500.0

    def _run_atop_prg_snapshot(self) -> List[str]:
        lines: List[str] = []
        try:
            if self.atop_bin:
                # Eseguiamo 2 campionamenti (intervallo 1s) per calcolare la CPU reale
                result = subprocess.run(
                    [self.atop_bin, "-P", "PRG", "1", "2"],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                
                all_prg = [l.strip() for l in result.stdout.splitlines() if "PRG" in l]
                
                # Scartiamo il primo snapshot (cumulativo) e prendiamo il secondo (istantaneo)
                if all_prg:
                    half = len(all_prg) // 2
                    lines = all_prg[half:]

            if not lines:
                logger.warning("Nessun dato atop, fallback su ps.")
                result = subprocess.run(
                    ["ps", "-eo", "pid,user,pcpu,rss,args", "--sort=-pcpu"],
                    capture_output=True, text=True, timeout=5
                )
                ps_output = result.stdout.splitlines()
                if len(ps_output) > 1:
                    # Formattiamo direttamente per l'output SOC
                    lines.append("    PID       USER    CPU%       MB  CMD")
                    lines.append("-" * 45)
                    for pl in ps_output[1:20]: # Top 20 processi
                        parts = pl.split(None, 4) # Split in max 5 colonne
                        if len(parts) == 5:
                            pid, user, cpu, rss, cmd = parts
                            try:
                                mem_mb = round(int(rss) / 1024, 1)
                            except:
                                mem_mb = 0.0
                            lines.append(f"{pid:>8} {user:<10} {cpu:>6} {mem_mb:>8}  {cmd}")
                    return lines # Ritorniamo subito, saltando il parsing atop
            return lines
        except Exception as e:
            logger.error(f"Errore cattura atop: {e}")
            return []

    def _parse_prg_line(self, line: str) -> Optional[Dict]:
        if "PRG" not in line: return None
        try:
            parts = line[line.find("PRG"):].split()
            if len(parts) < 15: return None

            host = parts[1]
            pid = parts[5]
            tid = parts[6]
            name_raw = parts[7]
            sys_ticks = parts[9]
            usr_ticks = parts[10]

            exe_path = ""
            for tok in parts:
                if tok.startswith("(/") and tok.endswith(")"):
                    exe_path = tok.strip("()")
                    break

            # --- CALCOLO CPU ---
            try:
                # Con snapshot '1 2', la somma dei ticks è la percentuale reale
                cpu = float(sys_ticks) + float(usr_ticks)
                if cpu > 100.0: cpu = 0.0 # Protezione per core logici
            except:
                cpu = 0.0

            # --- CALCOLO MEMORIA RSS ---
            mem_mb = 0.0
            try:
                last = parts[-1].strip()
                if last.isdigit():
                    mem_kb = int(last)
                    mem_mb = round(mem_kb / 1024, 1)
            except:
                mem_mb = 0.0

            name = name_raw.strip("()")
            cmd = exe_path if exe_path else name

            return {
                "host": host, "pid": pid, "tid": tid, "name": name,
                "cpu": cpu, "mem_mb": mem_mb, "cmd": cmd
            }
        except:
            return None

    def _is_noise(self, proc: Dict) -> bool:
        """Filtra i processi kernel e il rumore di sistema."""
        n = proc.get("name", "")
        noise_patterns = (
            "kworker", "ksoftirqd", "rcu_", "migration/", 
            "idle_inject", "cpuhp/", "watchdogd", "atop"
        )
        return n.startswith(noise_patterns)

    def get_live_snapshot(self, top_n: int = 15) -> str:
        raw_lines = self._run_atop_prg_snapshot()
        if not raw_lines: return "❌ Errore critico: Nessun dato disponibile."

        aggregated: Dict[str, Dict] = {}
        for line in raw_lines:
            p = self._parse_prg_line(line)
            if p and not self._is_noise(p):
                pid = p['pid']
                if pid not in aggregated:
                    aggregated[pid] = p
                else:
                    # Aggregazione thread: somma CPU e prendi RSS massimo
                    aggregated[pid]['cpu'] += p['cpu']
                    aggregated[pid]['mem_mb'] = max(aggregated[pid]['mem_mb'], p['mem_mb'])

        procs = list(aggregated.values())
        procs.sort(key=lambda x: x["cpu"], reverse=True)
        top_list = procs[:top_n]

        out = ["📊 **HOST LIVE SNAPSHOT (SOC-grade v3.3)**"]
        out.append("```")
        out.append(f"{'PID':>7} {'USER':>10} {'CPU%':>7} {'MB':>8}  CMD")
        out.append("-" * 45)

        for p in top_list:
            user = p.get("host", "root")[:10]
            out.append(f"{p['pid']:>7} {user:>10} {p['cpu']:>7.1f} {p['mem_mb']:>8.1f}  {p['cmd'][:25]}")
        out.append("```")

        anomalies = []
        for p in top_list:
            if p["cpu"] >= self.cpu_spike_threshold:
                anomalies.append(f"• PID `{p['pid']}` ({p['cmd']}) ➔ 🔥 **CPU Spike** ({p['cpu']:.1f}%)")
            if p["mem_mb"] >= self.mem_spike_threshold_mb:
                anomalies.append(f"• PID `{p['pid']}` ({p['cmd']}) ➔ ⚠️ **High RAM** ({p['mem_mb']} MB)")

        if anomalies:
            out.append("\n⚠️ **Rilevamenti SOC (Anomalie):**")
            out.extend(anomalies)
        else:
            out.append("\n✅ **Stato sistema:** Carico nominale.")

        out.append("\n📝 *Vista aggregata: thread raggruppati, sistema filtrato.*")
        return "\n".join(out)

# Funzione di interfaccia per il bot
def host_live_atop_handler(parts: List[str]) -> str:
    return AtopHandler().get_live_snapshot()
