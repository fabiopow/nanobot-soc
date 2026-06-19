# /opt/nanobot/modules/anomaly_explainer.py
import math
from collections import Counter
from datetime import datetime

class AnomalyExplainer:
    """
    Spiega perché un host è considerato anomalo confrontando i dati attuali con la baseline.
    Produce una narrativa SOC-grade con mapping MITRE e una 'Threat Persona' dell'anomalia.
    """

    def __init__(self, host_ip, current_data, baseline_data):
        self.host_ip = host_ip
        
        # --- FIX PROTEZIONE: Forza sempre il tipo dict ---
        if isinstance(current_data, list):
            self.current = current_data[0] if len(current_data) > 0 and isinstance(current_data[0], dict) else {}
        else:
            self.current = current_data if isinstance(current_data, dict) else {}

        if isinstance(baseline_data, list):
            self.baseline = baseline_data[0] if len(baseline_data) > 0 and isinstance(baseline_data[0], dict) else {}
        else:
            self.baseline = baseline_data if isinstance(baseline_data, dict) else {}
        # ------------------------------------------------

        self.findings = []
        self.score = 0
        self.mitre_ids = set()

        # Mapping nomi MITRE per la narrativa
        self._mitre_names = {
            "T1071.004": "DNS Beaconing / C2",
            "T1071.001": "Web Protocols (HTTP/S) C2",
            "T1568": "DGA / Dynamic DNS",
            "T1583.003": "Shared/Malicious Infrastructure",
            "T1203": "Exploitation for Client Execution / Scripted UA",
            "T1041": "Exfiltration Over C2 Channel",
        }

    # ---------------- DNS ANOMALY ----------------
    def check_dns_anomaly(self):
        curr = self.current.get("dns_count", 0)
        base = self.baseline.get("dns_avg", 1)
        
        # Ignoriamo volumi bassi o baseline in apprendimento
        if curr < 100 or base < 10: 
            return

        ratio = curr / base
        # Alziamo la soglia: segnala solo se è 5 volte il normale
        if ratio > 5.0:
            pct = int((ratio - 1) * 100)
            self.findings.append(f"Volume query DNS anomalo: {curr} query (+{pct}%)")
            self.score += 4
            self.mitre_ids.add("T1071.004")

    # ---------------- ENTROPY / DGA ----------------
    def check_entropy(self):
        entropy = self.current.get("avg_entropy", 0)
        if entropy > 4.2:
            self.findings.append(
                f"Entropia domini anomala: {entropy:.2f} (sospetto DGA)"
            )
            self.score += 5
            self.mitre_ids.add("T1568")

    # ---------------- ASN DEVIATION ----------------
    def check_asn_deviation(self):
        # Protezione aggiuntiva per i get che restituiscono liste
        curr_asn = set(self.current.get("asn_list", []) if isinstance(self.current.get("asn_list"), list) else [])
        base_asn = set(self.baseline.get("asn_seen", []) if isinstance(self.baseline.get("asn_seen"), list) else [])
        
        new_asn = curr_asn - base_asn
        if new_asn:
            for asn in list(new_asn)[:3]:
                self.findings.append(f"Contatto con nuovo ASN: `{asn}` (non presente in baseline)")
            self.score += 3
            self.mitre_ids.add("T1583.003")

    # ---------------- PORT / PROTOCOL DEVIATION ----------------
    def check_port_deviation(self):
        curr_ports = set(self.current.get("ports", []) if isinstance(self.current.get("ports"), list) else [])
        base_ports = set(self.baseline.get("ports_seen", []) if isinstance(self.baseline.get("ports_seen"), list) else [])
        
        new_ports = curr_ports - base_ports
        if new_ports:
            for p in sorted(new_ports):
                self.findings.append(f"Nuova porta osservata: `{p}` (non presente in baseline)")
                self.score += 2
                if p in (53, 5353):
                    self.mitre_ids.add("T1071.004")
                elif p in (443, 8443):
                    self.mitre_ids.add("T1071.001")

    # ---------------- USER-AGENT DEVIATION ----------------
    def check_user_agent(self):
        curr_ua = self.current.get("ua")
        base_ua = self.baseline.get("ua")
        if curr_ua and base_ua and curr_ua != base_ua:
            self.findings.append(
                f"User-Agent anomalo: `{curr_ua}` (baseline: `{base_ua}`)"
            )
            self.score += 3
            self.mitre_ids.add("T1203")

    # ---------------- NEW / RARE DOMAINS ----------------
    def check_new_domains(self):
        curr = set(self.current.get("domains", []) if isinstance(self.current.get("domains"), list) else [])
        base = set(self.baseline.get("domains_seen", []) if isinstance(self.baseline.get("domains_seen"), list) else [])
        new = curr - base
        if new:
            for d in list(new)[:5]:
                self.findings.append(f"Dominio raro/nuovo: `{d}` (non visto in baseline)")
            self.score += 3
            self.mitre_ids.add("T1568")

    # ---------------- EXFILTRATION (VOLUME) ----------------
    def check_exfiltration(self):
        curr_out = self.current.get("bytes_out", 0)
        base_out = self.baseline.get("bytes_out_avg", 1)
        if base_out <= 0:
            return

        ratio = curr_out / base_out
        if ratio > 5.0:
            self.findings.append(
                f"Traffico in uscita +{int((ratio - 1) * 100)}% rispetto alla baseline (possibile esfiltrazione)"
            )
            self.score += 5
            self.mitre_ids.add("T1041")

    # ---------------- BEACONING DETECTOR ----------------
    def check_beaconing(self):
        ts_list = self.current.get("timestamps", [])
        if not isinstance(ts_list, list) or len(ts_list) < 5:
            return

        parsed = []
        for t in ts_list:
            try:
                dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
                parsed.append(dt.timestamp())
            except Exception:
                continue

        if len(parsed) < 5:
            return

        parsed.sort()
        intervals = [
            parsed[i + 1] - parsed[i]
            for i in range(len(parsed) - 1)
            if (parsed[i + 1] - parsed[i]) > 0
        ]
        if not intervals:
            return

        avg = sum(intervals) / len(intervals)
        std_dev = math.sqrt(sum((x - avg) ** 2 for x in intervals) / len(intervals))
        jitter = std_dev / avg if avg > 0 else 1

        if avg < 1200 and jitter < 0.25:
            self.findings.append(
                f"Pattern temporale regolare (Beaconing): ~{int(avg)}s (Jitter: {jitter:.1%})"
            )
            self.score += 5
            self.mitre_ids.add("T1071.004")

    # ---------------- VERDETTO ----------------
    def get_verdict(self):
        if self.score >= 18: return "🔴 ANOMALIA FORTE"
        if self.score >= 10: return "🟡 ANOMALIA MEDIA"
        if self.score >= 5:  return "⚪ ANOMALIA DEBOLE"
        return "💨 RUMORE"

    # ---------------- THREAT PERSONA ----------------
    def build_persona(self) -> str:
        traits = []
        if any("DNS" in f for f in self.findings): traits.append("DNS spike")
        if any("Entropia" in f for f in self.findings): traits.append("Domini ad alta entropia")
        if any("Beaconing" in f for f in self.findings): traits.append("Beaconing regolare")
        if any("Nuova porta" in f for f in self.findings): traits.append("Uso di porte non standard")
        if any("User-Agent anomalo" in f for f in self.findings): traits.append("User-Agent sospetto / automazione")
        if any("Traffico in uscita" in f for f in self.findings): traits.append("Possibile esfiltrazione dati")
        if any("Nuovo ASN" in f for f in self.findings): traits.append("Contatto con infrastruttura non abituale")

        if not traits:
            return "Nessun tratto distintivo forte rilevato."
        return " | ".join(traits)

    # ---------------- INTERPRETAZIONE ----------------
    def _generate_interpretation(self):
        if "T1071.004" in self.mitre_ids and "T1568" in self.mitre_ids:
            return "un possibile beaconing C2 che utilizza domini DGA."
        if "T1041" in self.mitre_ids and ("T1071.001" in self.mitre_ids or "T1071.004" in self.mitre_ids):
            return "una possibile esfiltrazione dati su canale C2."
        if "T1583.003" in self.mitre_ids:
            return "contatto con infrastruttura potenzialmente malevola o non abituale."
        if "T1203" in self.mitre_ids:
            return "uso di uno User-Agent anomalo, compatibile con script o tooling."
        if "T1071.004" in self.mitre_ids:
            return "un possibile canale C2 basato su DNS."
        return "attività insolita che richiede approfondimento."

    # ---------------- NARRATIVA FINALE ----------------
    def explain(self) -> str:
        # Esecuzione di tutti i controlli
        self.check_dns_anomaly()
        self.check_entropy()
        self.check_asn_deviation()
        self.check_port_deviation()
        self.check_user_agent()
        self.check_new_domains()
        self.check_exfiltration()
        self.check_beaconing()

        report = [
            f"📖 **ANOMALY EXPLAINER** — `{self.host_ip}`\n",
            "📌 **Perché è anomalo:**",
        ]

        if self.findings:
            report.extend([f" • {f}" for f in self.findings])
        else:
            report.append(" • Nessuna deviazione significativa rilevata.")

        report.append(f"\n🧠 **Threat Persona dell'anomalia:**\n{self.build_persona()}")
        report.append(f"\n🎭 **Interpretazione:**\nIl comportamento indica {self._generate_interpretation()}")

        if self.mitre_ids:
            report.append("\n🛡️ **Mapping MITRE ATT&CK:**")
            for mid in sorted(self.mitre_ids):
                name = self._mitre_names.get(mid, "Technique")
                report.append(f" • `{mid}` ({name})")

        report.append(f"\n⚖️ **Verdetto finale:** {self.get_verdict()} (Score: {self.score})")

        return "\n".join(report)
