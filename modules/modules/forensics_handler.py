# /opt/nanobot/modules/forensics_handler.py
import subprocess
import logging
import datetime
import re
import os
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)

class ForensicsHandler:
    """
    Modulo forense host-based ENTERPRISE per Nanobot.
    Analisi Kernel-level tramite Process Accounting (acct).
    """

    def __init__(self):
        # Percorso accounting (Ubuntu Noble / varianti)
        self.acct_log = (
            "/var/log/account/pacct"
            if os.path.exists("/var/log/account/pacct")
            else "/var/account/pacct"
        )

    # ---------------- UTILS ----------------

    def _extract_datetime_from_lastcomm_line(self, line: str) -> Optional[datetime.datetime]:
        """Estrae datetime da una riga lastcomm (es. Mon May 11 19:25)."""
        match = re.search(r"(\w{3})\s+(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2})", line)
        if not match:
            return None
        try:
            current_year = datetime.datetime.now().year
            current_month = datetime.datetime.now().month
            month_str = match.group(2)
            day_str_full = f"{month_str} {match.group(3)} {match.group(4)} {current_year}"
            dt = datetime.datetime.strptime(day_str_full, "%b %d %H:%M %Y")
            
            # Rolling year fix: se il mese estratto è > 6 mesi nel futuro rispetto ad oggi, 
            # assumiamo che sia dell'anno scorso.
            if (dt.month - current_month) > 6:
                dt = dt.replace(year=current_year - 1)
            return dt
        except Exception as e:
            logger.error(f"Errore parsing data forensics: {e}")
            return None

    def _detect_flags(self, full_line: str) -> List[str]:
        """Analisi euristica per identificare comportamenti sospetti."""
        flags = []
        parts = full_line.split()
        if not parts:
            return flags

        cmd = parts[0].lower()

        # Path sospetti
        if any(p in full_line for p in ["/tmp", "/dev/shm", "/var/tmp"]):
            flags.append("esecuzione da path temporaneo")

        # Scripting & Shells
        if any(cmd.endswith(ext) for ext in [".sh", ".py", ".pl", ".php"]):
            flags.append("esecuzione script")
        if cmd in ("bash", "sh", "zsh", "ksh", "dash"):
            flags.append("shell interattiva/scripting")
        if cmd in ("python", "python3", "perl", "ruby", "php", "lua"):
            flags.append("interprete linguaggio scripting")

        # Network & Pivoting
        if cmd in ("nc", "ncat", "netcat", "socat", "ssh", "telnet", "rlogin"):
            flags.append("strumento rete/pivoting")
        if "curl" in full_line or "wget" in full_line:
            flags.append("download/trasferimento remoto")

        # File Manipulation & Exfiltration
        if any(c in cmd for c in ["tar", "zip", "7z", "gzip", "base64", "scp"]):
            flags.append("offuscamento/preparazione esfiltrazione")
        if "chmod +x" in full_line or "chown" in full_line:
            flags.append("manipolazione permessi/owner")
        
        # Discovery
        if cmd in ("whoami", "id", "hostname", "uname", "ifconfig", "ip"):
            flags.append("sistema/network discovery")

        return flags

    def _mitre_mapping(self, flags: List[str]) -> List[str]:
        """Mappa i flag in tecniche MITRE ATT&CK."""
        mapping = {
            "script": "T1059",      # Command and Scripting Interpreter
            "temporaneo": "T1204",  # User Execution
            "pivoting": "T1090",    # Proxy / Pivoting
            "rete": "T1090",
            "download": "T1105",    # Ingress Tool Transfer
            "permessi": "T1222",    # File Permissions Modification
            "discovery": "T1082",   # System Information Discovery
            "esfiltrazione": "T1560" # Archive Collected Data
        }
        mitre = set()
        for f in flags:
            for key, code in mapping.items():
                if key in f:
                    mitre.add(code)
        return sorted(list(mitre))

    def _build_persona(self, analyzed_lines: List[Dict]) -> str:
        """Costruisce il profilo sintetico dell'attaccante."""
        all_flags = [f for d in analyzed_lines for f in d["flags"]]
        if not all_flags:
            return "Attività ordinaria / Nessun tratto sospetto."
        
        traits = sorted(list(set(all_flags)))
        return " | ".join(traits)

    def _format_report(self, analyzed: List[Dict], header: str) -> str:
        """Versione estetica avanzata per SOC Display."""
        mitre_global = set()
        body_lines = []

        for item in analyzed:
            line = item["line"]
            flags = item["flags"]
            mitre = item["mitre"]
            
            # Parsing della riga per isolare gli elementi
            parts = line.split()
            cmd = f"`{parts[0]}`" if parts else "???"
            user = f"*{parts[2]}*" if len(parts) > 2 else "unknown"
            time = " ".join(parts[-4:]) if len(parts) > 4 else ""

            # Costruzione riga principale
            entry = f"🕒 {time} | {cmd} (User: {user})"
            
            # Aggiunta indicatori di rischio
            if flags:
                entry += f"\n  └ 🔴 **ALERT:** _{', '.join(flags)}_"
            if mitre:
                entry += f" — `[{', '.join(mitre)}]`"
                mitre_global.update(mitre)
            
            body_lines.append(entry)

        # Costruzione Output Finale
        out = [f"### {header}"]
        out.append("---")
        out.extend(body_lines)
        out.append("---")

        # Sezione Threat Intelligence
        persona = self._build_persona(analyzed)
        out.append(f"🧠 **THREAT PROFILE:** `{persona.upper()}`")

        if mitre_global:
            mitre_list = " ".join([f"`{m}`" for m in sorted(mitre_global)])
            out.append(f"🛡️ **MITRE ATT&CK MATRIX:** {mitre_list}")

        return "\n".join(out)

    # ---------------- LASTCOMM: COMANDI RECENTI ----------------
    def get_last_commands(self, limit: int = 20, filter_cmd: Optional[str] = None) -> str:
        """Estrae comandi recenti garantendo la freschezza dei dati."""
        try:
            # Chiamata pulita a lastcomm
            result = subprocess.run(
                ["lastcomm", "--file", self.acct_log],
                capture_output=True,
                text=True,
                check=True
            )

            # Trasforma in lista e pulisce
            lines = [l for l in result.stdout.splitlines() if l.strip()]

            # Applica filtro se presente
            if filter_cmd:
                lines = [l for l in lines if filter_cmd.lower() in l.lower()]

            # --- LA LOGICA SOC ---
            # Prendiamo gli ultimi 'limit' (i più recenti nel file)
            # e li invertiamo per avere l'ultimo in assoluto in CIMA.
            recent = lines[-limit:][::-1]

            if not recent:
                return "🔍 Log vuoto. Genera attività (es. lancia 'ls') e riprova."

            analyzed = []
            for line in recent:
                flags = self._detect_flags(line)
                mitre = self._mitre_mapping(flags)
                analyzed.append({
                    "line": line,
                    "flags": flags,
                    "mitre": mitre,
                })

            header = "🕵️ **FORENSICS: LIVE MONITORING**\n"
            return self._format_report(analyzed, header)

        except Exception as e:
            return f"❌ Errore critico: {e}"

    # ---------------- FINESTRA INCIDENTE ----------------
    def get_incident_window(self, minutes: int = 5) -> str:
        """
        Analizza i comandi eseguiti negli ultimi X minuti.
        Ideale per correlazione automatica dopo un alert SOC.
        """
        now = datetime.datetime.now()
        start_time = now - datetime.timedelta(minutes=minutes)

        try:
            # Rimossa l'opzione --format aw incompatibile
            # Usiamo --file per puntare al log corretto
            result = subprocess.run(
                ["lastcomm", "--file", self.acct_log],
                capture_output=True,
                text=True,
                check=True, # check=True solleva un'eccezione se il comando fallisce
            )

            lines = [l for l in result.stdout.splitlines() if l.strip()]

            relevant = []
            for line in reversed(lines):
                dt = self._extract_datetime_from_lastcomm_line(line)

                # Se la data è valida e rientra nella finestra temporale
                if dt and dt >= start_time:
                    flags = self._detect_flags(line)
                    mitre = self._mitre_mapping(flags)
                    relevant.append(
                        {
                            "line": line,
                            "time": dt,
                            "flags": flags,
                            "mitre": mitre,
                        }
                    )

            if not relevant:
                return f"✅ Nessuna attività rilevata negli ultimi {minutes} minuti."

            header = f"🚨 **ATTIVITÀ NELLA FINESTRA INCIDENTE (ultimi {minutes} minuti)**\n"
            header += "—" * 20

            # Restituiamo il report formattato tramite l'helper SOC-grade
            return self._format_report(relevant, header)

        except subprocess.CalledProcessError as e:
            logger.error(f"Errore esecuzione lastcomm: {e.stderr}")
            return "❌ Errore sistema accounting: Assicurati che 'acct' sia attivo."
        except Exception as e:
            logger.error(f"Errore finestra temporale forense: {e}")
            return f"❌ Errore analisi temporale: {e}"


    def search_system_logs(self, keyword: str) -> str:
        """Cerca in auth.log/syslog se è un IP, con output SOC formattato e aggregato."""
        import ipaddress
        is_ip = False
        try:
            ipaddress.ip_address(keyword)
            is_ip = True
        except ValueError:
            pass

        if is_ip:
            logs_to_check = ["/var/log/auth.log", "/var/log/syslog"]
            matches = []
            
            for log_path in logs_to_check:
                if os.path.exists(log_path):
                    try:
                        with open(log_path, 'r') as f:
                            for line in f:
                                if keyword in line:
                                    matches.append(line.strip())
                    except Exception:
                        continue
            
            if not matches:
                return f"🔍 Nessun log trovato per l'IP `{keyword}` nei log di sistema recenti."
            
            # --- ANALISI E AGGREGAZIONE SOC ---
            ssh_success = [m for m in matches if "sshd" in m and "Accepted" in m]
            ssh_failed = [m for m in matches if "sshd" in m and ("Failed" in m or "failure" in m)]
            other = [m for m in matches if m not in ssh_success and m not in ssh_failed]
            
            out = [f"🔍 **RICERCA SOC: IP `{keyword}`**"]
            out.append(f"📊 **Riepilogo:** {len(matches)} occorrenze totali nei log di sistema.")
            out.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            
            # Helper per pulire il messaggio dal timestamp e hostname iniziale
            def clean_msg(line):
                # Cerca il primo "]:" (es. sshd[123]:) e prende tutto ciò che segue
                match = re.search(r'\]\s*:\s*(.*)', line)
                return match.group(1).strip() if match else line
            
            if ssh_success:
                out.append(f"✅ **Login Riusciti:** {len(ssh_success)}")
                for line in ssh_success[-3:]: # Ultimi 3
                    out.append(f"  └ _{clean_msg(line)}_")
                    
            if ssh_failed:
                out.append(f"❌ **Login Falliti:** {len(ssh_failed)}")
                for line in ssh_failed[-3:]:
                    out.append(f"  └ _{clean_msg(line)}_")
                    
            if other:
                out.append(f"ℹ️ **Altri Eventi (Rete/Sistema):** {len(other)}")
                for line in other[-3:]:
                    msg = clean_msg(line)
                    out.append(f"  └ _{msg[:120]}{'...' if len(msg)>120 else ''}_")
                    
            out.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            out.append("💡 _Suggerimento: Usa `/host_incident 60` per correlare con attività recenti._")
            
            return "\n".join(out)
        else:
            # Cerca in pacct (comandi eseguiti)
            return self.get_last_commands(limit=20, filter_cmd=keyword)
