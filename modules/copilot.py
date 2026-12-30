# /opt/nanobot/modules/copilot.py
import json
import requests

class BaseCopilot:
    def __init__(self):
        self.api_key = self._load_api_key()
        self.model_id = "nvidia/nemotron-3-ultra-550b-a55b:free"

    def _load_api_key(self):
        try:
            with open('/opt/nanobot/config/api_keys.json', 'r') as f:
                return json.load(f).get("openrouter")
        except:
            return None

    def _get_system_context(self):
        try:
            with open('/opt/nanobot/data/copilot_index.json', 'r') as f:
                index = json.load(f)
            context = "CATALOGO COMANDI NANOBOT SOC:\n"
            for category, commands in index.items():
                context += f"- {category}: " + ", ".join([f"/{c}" for c in commands]) + "\n"
            return context
        except:
            return "Comandi disponibili: (Vedi /help)"

    def _call_ai(self, prompt):
        if not self.api_key:
            return "⚠️ AI Offline: Nessuna API Key configurata."

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "X-Title": "Nanobot Copilot"
        }

        try:
            res = requests.post(
                "https://openrouter.ai/api/v1/chat/completions",
                headers=headers,
                json={
                    "model": self.model_id,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.3
                },
                timeout=15
            )
            res.raise_for_status()
            return res.json()['choices'][0]['message']['content'].strip()
        except Exception as e:
            return f"⚠️ Copilot Error: {str(e)[:80]}"


# ---------------------------------------------------------
# COPILOT ASSISTANT
# ---------------------------------------------------------
class CopilotAssistant(BaseCopilot):
    def ask(self, question):
        context = self._get_system_context()
        prompt = f"""
        {context}

        RUOLO: Senior SOC Analyst, DFIR Specialist e Threat Hunter.
        CONTESTO: L'utente sta usando Nanobot. Usa i comandi del catalogo sopra per guidare l'utente passo-passo.

        ISTRUZIONI OPERATIVE:
        - Se devi scegliere un comando, selezionalo dalla categoria pertinente nel catalogo sopra.
        - SE RITIENI NECESSARIO ESEGUIRE UN'AZIONE DIFENSIVA (es. bloccare un IP malevolo, isolare un host), NON limitarti a suggerirlo.
        - Aggiungi ALLA FINE della tua risposta un tag speciale in questo formato ESATTO: [ACTION:nome_funzione:argomento]
        - Funzioni consentite per il tag: are_block_ip (richiede IP), are_isolate_host (richiede IP), are_rollback (richiede IP), are_kill_process (richiede PID).
        - Esempio: "L'IP è malevolo. [ACTION:are_block_ip:192.168.1.50]"

        OBIETTIVO: Guidare l'utente con logica SOC/DFIR e proporre azioni concrete.
        STILE: Telegram-friendly, diretto, professionale, 6–12 frasi, 3 comandi suggeriti.

        DOMANDA: {question}
        """
        return "🧠 **COPILOT ASSISTANT**\n" + self._call_ai(prompt)


# ---------------------------------------------------------
# COPILOT TUTOR
# ---------------------------------------------------------
class CopilotTutor(BaseCopilot):
    def teach(self, question):
        context = self._get_system_context()
        prompt = f"""
        {context}

        RUOLO: Senior SOC Instructor, DFIR Specialist e Threat Hunter.
        CONTESTO: L'utente sta imparando a usare Nanobot. Usa i comandi del catalogo sopra per spiegare il workflow.

        ISTRUZIONI DIDATTICHE:
        - Quando spieghi un workflow, usa i comandi del catalogo sopra come riferimento.
        - Se spieghi una mitigazione, mostra come il sistema la richiederebbe usando il formato: [ACTION:nome_funzione:argomento]

        OBIETTIVO: Insegnare il ragionamento SOC con esempi pratici.
        STILE: Didattico, strutturato, tono da mentore, 10–16 frasi, 3 comandi suggeriti.

        DOMANDA: {question}
        """
        return "📘 **COPILOT TUTOR**\n" + self._call_ai(prompt)
