# /opt/nanobot/modules/ai_dispatcher.py
import json
import requests

class AIDispatcher:
    def __init__(self, use_ai_threshold=50):
        self.threshold = use_ai_threshold
        self.api_key = self._load_api_key()
        # Modello confermato dallo stress test omni
        self.model_id = "nvidia/nemotron-3-ultra-550b-a55b:free"  # ID corretto e attivo su OpenRouter
        self.fallback_model = "google/gemini-2.5-flash-lite"  # Fallback sicuro se il principale fallisce

    def _load_api_key(self):
        import os
        # Priorità: File JSON > Variabile d'ambiente
        try:
            with open('/opt/nanobot/config/api_keys.json', 'r') as f:
                key = json.load(f).get("openrouter")
                if key:
                    return key
        except FileNotFoundError:
            pass
        except Exception:
            pass
            
        # Fallback su variabile d'ambiente (configurata in systemd)
        return os.environ.get("OPENROUTER_API_KEY")

    def build_incident_ai_story(self, ip, events):
        """Narrativa avanzata per debriefing colleghi SOC."""
        if not self.api_key: return "⚠️ AI Offline."
        event_summary = [f"🕒 {e.get('ts')} | {e.get('icon')} {e.get('type')} -> {e.get('raw')}" for e in events]
        prompt = f"RUOLO: Senior SOC Analyst. Host: {ip}. EVENTI:\n{chr(10).join(event_summary)}\n\nLINEE GUIDA: Sintesi operativa, analisi moduli (L7, Persona, Policy), rischio e azione suggerita. Max 200 parole. Italiano."
        return self._call_custom_prompt(prompt, prefix="🤖 **NARRATIVA AI MULTI-LAYER**")

    def build_incident_ai_forensic(self, ip, events):
        """Modalità Forense Avanzata (DFIR) per ricostruzione incidenti."""
        if not self.api_key: return "⚠️ AI Offline."
        event_summary = [f"🕒 {e.get('ts')} | {e.get('icon')} {e.get('type')} -> {e.get('raw')}" for e in events]
        prompt = f"RUOLO: DFIR Specialist. Host: {ip}. EVENTI:\n{chr(10).join(event_summary)}\n\nLINEE GUIDA: Ricostruzione temporale, IoC, Kill Chain e MITRE ATT&CK. Stile professionale. Max 300 parole. Italiano."
        return self._call_custom_prompt(prompt, prefix="🧪 **AI FORENSIC REPORT**")

    def build_incident_ai_exec(self, ip, events):
        """Executive Summary per CISO (Management Level)."""
        if not self.api_key: return "⚠️ AI Offline."
        event_summary = [f"{e.get('ts')} | {e.get('type')} -> {e.get('raw')}" for e in events]
        prompt = f"RUOLO: CISO. Host: {ip}. EVENTI:\n{chr(10).join(event_summary)}\n\nLINEE GUIDA: Sintesi 6-8 righe. Rischio business, impatto potenziale, singola azione prioritaria. Italiano."
        return self._call_custom_prompt(prompt, prefix="📊 **AI EXECUTIVE SUMMARY**")

    def build_incident_ai_summary(self, ip, events):
        """Triage rapido (3-4 frasi) per decisioni immediate."""
        if not self.api_key: return "⚠️ AI Offline."
        event_summary = [f"{e.get('ts')} | {e.get('type')} -> {e.get('raw')}" for e in events]
        prompt = f"RUOLO: SOC Triage Specialist. Host: {ip}. EVENTI:\n{chr(10).join(event_summary)}\n\nLINEE GUIDA: Max 4 frasi. Rischio, evento critico, natura incidente, azione immediata. Italiano."
        return self._call_custom_prompt(prompt, prefix="⚡ **AI INCIDENT SUMMARY**")

    def build_incident_ai_mitre(self, ip, events):
        """Analisi specifica basata su MITRE ATT&CK Intelligence."""
        if not self.api_key: return "⚠️ AI Offline."
        event_summary = [f"{e.get('ts')} | {e.get('icon')} {e.get('type')} -> {e.get('raw')}" for e in events]
        prompt = f"RUOLO: MITRE ATT&CK Analyst. Host: {ip}. EVENTI:\n{chr(10).join(event_summary)}\n\nLINEE GUIDA: Mappa Tecniche (Txxxx), Tattiche, Kill Chain e obiettivi attaccante. Max 220 parole. Italiano."
        return self._call_custom_prompt(prompt, prefix="🛡️ **AI MITRE ANALYSIS**")

    def build_incident_ai_fullstack(self, ip, events):
        """
        Super-report combinato: Summary + Story + DFIR + MITRE + Exec.
        """
        if not self.api_key:
            return "⚠️ AI Offline."

        event_summary = [f"{e.get('ts')} | {e.get('icon')} {e.get('type')} -> {e.get('raw')}" for e in events]

        prompt = f"""
        RUOLO: Senior Incident Commander (SOC + DFIR + CISO + Threat Intel).
        TARGET: Host {ip}

        DATI EVENTI:
        {chr(10).join(event_summary)}

        OBIETTIVO:
        Generare un report strutturato con le seguenti SEZIONI:

        1. AI SUMMARY (triage rapido, 3-4 frasi).
        2. SOC STORY (narrativa operativa, cosa è successo).
        3. DFIR ANALYSIS (ricostruzione tecnica, IoC, Kill Chain).
        4. MITRE MAPPING (Tattiche, Tecniche, obiettivo attaccante).
        5. EXECUTIVE SUMMARY (impatto business + azione prioritaria).

        REGOLE:
        - Usa intestazioni chiare per ogni sezione.
        - Stile professionale, leggibile, in Italiano.
        - Evita ridondanze inutili.
        """

        return self._call_custom_prompt(prompt, prefix="🧩 **AI FULLSTACK INCIDENT REPORT**")

    def build_incident_ai_autopilot(self, ip, events):
        """
        Modalità Autopilot: la IA decide cosa enfatizzare e cosa raccomandare.
        """
        if not self.api_key:
            return "⚠️ AI Offline."

        event_summary = [f"{e.get('ts')} | {e.get('icon')} {e.get('type')} -> {e.get('raw')}" for e in events]

        prompt = f"""
        RUOLO: Autonomous SOC Assistant (Autopilot Mode).
        TARGET: Host {ip}

        DATI EVENTI:
        {chr(10).join(event_summary)}

        OBIETTIVO:
        Agire come un analista SOC che prende in mano l'incidente:
        - Valuta il rischio.
        - Decide se isolare o meno l'host.
        - Suggerisce le prossime 2-3 azioni operative.
        - Indica se è necessaria escalation (Sì/No e perché).

        REGOLE:
        - Stile diretto, operativo.
        - Massimo 10-12 frasi.
        - Lingua: Italiano.
        """

        return self._call_custom_prompt(prompt, prefix="🧠 **AI AUTOPILOT INCIDENT HANDLING**")

    def build_incident_ai_chain(self, ip, events):
        """
        Ricostruzione completa della Cyber Kill Chain.
        """
        if not self.api_key:
            return "⚠️ AI Offline."

        event_summary = [
            f"{e.get('ts')} | {e.get('icon')} {e.get('type')} -> {e.get('raw')}"
            for e in events
        ]

        prompt = f"""
        RUOLO: Cyber Kill Chain Specialist.
        TARGET: Host {ip}

        EVENTI:
        {chr(10).join(event_summary)}

        OBIETTIVO:
        Ricostruire l'intera Cyber Kill Chain:
        - Reconnaissance
        - Weaponization
        - Delivery
        - Exploitation
        - Installation
        - Command & Control
        - Exfiltration

        REGOLE:
        - Indica per ogni fase quali eventi la supportano.
        - Se una fase non è presente, dichiaralo esplicitamente.
        - Stile tecnico, preciso, in Italiano.
        - Max 250 parole.
        """

        return self._call_custom_prompt(prompt, prefix="🔗 **AI KILL CHAIN RECONSTRUCTION**")

    def build_incident_ai_rootcause(self, ip, events):
        """
        Root Cause Analysis (RCA) dell'incidente.
        """
        if not self.api_key:
            return "⚠️ AI Offline."

        event_summary = [
            f"{e.get('ts')} | {e.get('icon')} {e.get('type')} -> {e.get('raw')}"
            for e in events
        ]

        prompt = f"""
        RUOLO: Incident Response Root Cause Analyst.
        TARGET: Host {ip}

        EVENTI:
        {chr(10).join(event_summary)}

        OBIETTIVO:
        Identificare la causa radice dell'incidente:
        - Qual è stato il primo evento anomalo?
        - Quale vulnerabilità o comportamento lo ha reso possibile?
        - Quale modulo (L7, Persona, Policy, Audit) ha mostrato il primo segnale?
        - Quale è la catena causale completa?

        REGOLE:
        - Fornisci una singola causa radice principale.
        - Aggiungi 2 cause contributive.
        - Stile: DFIR + Threat Intel.
        - Max 200 parole.
        """

        return self._call_custom_prompt(prompt, prefix="🧬 **AI ROOT CAUSE ANALYSIS**")

    def build_incident_ai_predict(self, ip, events):
        """
        Predizione della prossima fase dell'attacco.
        """
        if not self.api_key:
            return "⚠️ AI Offline."

        event_summary = [
            f"{e.get('ts')} | {e.get('icon')} {e.get('type')} -> {e.get('raw')}"
            for e in events
        ]

        prompt = f"""
        RUOLO: Cyber Threat Prediction Analyst.
        TARGET: Host {ip}

        EVENTI:
        {chr(10).join(event_summary)}

        OBIETTIVO:
        Predire la prossima fase dell'attacco basandosi su:
        - pattern comportamentali
        - MITRE ATT&CK
        - Kill Chain
        - cambi di Persona
        - violazioni Policy
        - traffico L7

        REGOLE:
        - Indica la prossima fase probabile (es. Lateral Movement, C2, Exfiltration).
        - Fornisci una percentuale di confidenza.
        - Suggerisci una contromisura preventiva.
        - Max 150 parole.
        - Italiano.
        """

        return self._call_custom_prompt(prompt, prefix="🔮 **AI THREAT PREDICTION**")


    def build_incident_ai_compare(self, ip1, ip2, events1, events2):
        """
        Confronto tra due host: pattern comuni, differenze, rischio relativo.
        """
        if not self.api_key:
            return "⚠️ AI Offline."

        ev1 = [f"{e.get('ts')} | {e.get('icon')} {e.get('type')} -> {e.get('raw')}" for e in events1]
        ev2 = [f"{e.get('ts')} | {e.get('icon')} {e.get('type')} -> {e.get('raw')}" for e in events2]

        prompt = f"""
        RUOLO: Threat Hunter & SOC Analyst.
        TARGET: Confronto tra Host {ip1} e Host {ip2}.

        EVENTI HOST {ip1}:
        {chr(10).join(ev1)}

        EVENTI HOST {ip2}:
        {chr(10).join(ev2)}

        OBIETTIVO:
        - Identificare pattern comuni (es. stesso C2, stesse policy violate).
        - Evidenziare differenze chiave (es. uno esfiltra, l'altro solo scan).
        - Valutare il rischio relativo (chi è più pericoloso e perché).
        - Suggerire quale host ha priorità di intervento.

        REGOLE:
        - Stile tecnico ma leggibile.
        - Massimo 200-250 parole.
        - Lingua: Italiano.
        """

        return self._call_custom_prompt(prompt, prefix="⚖️ **AI INCIDENT COMPARE**")

    def get_hybrid_narrative(self, target_ip, events):
        """Analisi ibrida legacy per credenziali in chiaro."""
        has_alerts = any(e.get('event_type') == 'alert' for e in events)
        critical_pattern = any('password' in str(e.get('alert', {}).get('signature', '')).lower() for e in events)
        if (has_alerts or critical_pattern) and self.api_key:
            priority_events = self._get_high_priority_events(events)
            return self._call_openrouter_intelligence(target_ip, priority_events)
        return "✅ **VERDETTO: NOMINALE**\nAttività standard."

    def _get_high_priority_events(self, events, top_n=15):
        scored = []
        for e in events:
            w = 0
            sig = str(e.get('alert', {}).get('signature', '')).lower()
            if 'password' in sig: w += 500
            elif e.get('event_type') == 'alert': w += 100
            scored.append((w, e))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [x[1] for x in scored[:top_n]]

    def _call_openrouter_intelligence(self, ip, events):
        alerts = list(set([e['alert'].get('signature') for e in events if e.get('alert')]))
        prompt = f"Analisi IP: {ip}. Alert: {alerts}. Focus furto credenziali."
        return self._call_custom_prompt(prompt, prefix="🚨 **AI INVESTIGATION (CRITICAL)**")

    def _call_custom_prompt(self, prompt, prefix="🤖 **AI SOC**"):
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json", "X-Title": "Nanobot SOC"}
        try:
            # Tentativo con modello principale
            res = requests.post("https://openrouter.ai/api/v1/chat/completions", headers=headers,
                                json={"model": self.model_id, "messages": [{"role": "user", "content": prompt}], "temperature": 0.3}, timeout=15)
            
            # Fallback su 404 (modello rimosso) o errori transitori (429/502/503)
            if res.status_code in (404, 429, 502, 503) and hasattr(self, 'fallback_model'):
                res = requests.post("https://openrouter.ai/api/v1/chat/completions", headers=headers,
                                    json={"model": self.fallback_model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.3}, timeout=15)
            
            res.raise_for_status()
            return f"{prefix}\n{res.json()['choices'][0]['message']['content'].strip()}"
        except Exception as e:
            return f"⚠️ **IA ERROR**: {str(e)}"  # Errore completo per debug
