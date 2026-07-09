# 🤝 Contributing to Nanobot SOC

Grazie per il tuo interesse nel contribuire a Nanobot SOC Engine! 🛡️

## 📋 Come Contribuire

### 🐛 Segnalare Bug

1. Verifica che il bug non sia già stato segnalato nelle Issues
2. Apri una nuova issue usando il template "Bug Report"
3. Includi:
    - Descrizione chiara del problema
    - Passi per riprodurre il bug
    - Comportamento atteso vs effettivo
    - Log rilevanti (se disponibili)
    - Versione del sistema e ambiente

### 💡 Suggerire Miglioramenti

1. Apri una issue con il template "Feature Request"
2. Descrivi la funzionalità proposta
3. Spiega perché sarebbe utile
4. Fornisci esempi di utilizzo se possibile

### 💻 Contribuire Codice

#### Setup Ambiente di Sviluppo

    # Fork il repository
    git clone http://192.168.1.195:3000/fabiopow/nanobot.git
    cd nanobot

    # Crea branch per la tua feature
    git checkout -b feature/nome-feature

    # Installa dipendenze di sviluppo
    pip3 install -r requirements-dev.txt

    # Configura pre-commit hooks
    pre-commit install

#### Linee Guida Codice

**Stile:**
- Segui PEP 8
- Usa 4 spazi per indentazione
- Massimo 100 caratteri per riga
- Nomi funzioni/variabili in snake_case
- Nomi classi in PascalCase

**Documentazione:**
- Documenta tutte le funzioni pubbliche con docstring
- Usa Google style per le docstring
- Includi esempi di utilizzo quando possibile

**Test:**
- Scrivi test per ogni nuova funzionalità
- Mantieni coverage > 70%
- Esegui `pytest` prima di commit

**Commit:**
- Usa commit message descrittivi
- Segui il formato: `tipo: descrizione breve`
- Tipi: feat, fix, docs, style, refactor, test, chore

Esempio:

    git commit -m "feat: added JA3 fingerprinting to fusion engine"

#### Processo di Pull Request

1. **Fork** il repository
2. **Crea** un branch per la tua feature
3. **Commit** le tue modifiche
4. **Push** al branch
5. **Apri** una Pull Request

#### Code Review

Tutte le PR richiedono almeno una review prima del merge. I reviewer controlleranno:

- ✅ Codice segue le linee guida
- ✅ Test sono presenti e passano
- ✅ Documentazione è aggiornata
- ✅ Nessun bug introdotto
- ✅ Performance non degradate

### 🧩 Sviluppo Moduli

#### Struttura Modulo

    """
    Nome Modulo: example_module.py
    Descrizione: Breve descrizione del modulo
    Autore: Tuo Nome
    Versione: 1.0.0
    """

    import logging
    from typing import Optional, Dict, Any

    logger = logging.getLogger(__name__)

    class ExampleModule:
        """Classe principale del modulo."""

        def __init__(self, config: Dict[str, Any]):
            """Inizializza il modulo.

            Args:
                config: Configurazione del modulo
            """
            self.config = config
            logger.info("ExampleModule initialized")

        def process(self, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            """Processa i dati in input.

            Args:
                data: Dati da processare

            Returns:
                Risultato del processing o None se errore
            """
            try:
                result = self._analyze(data)
                return result
            except Exception as e:
                logger.error(f"Error processing data: {e}")
                return None

#### Testing Moduli

    # tests/test_example_module.py
    import pytest
    from modules.example_module import ExampleModule

    class TestExampleModule:

        def test_init(self):
            """Test inizializzazione."""
            config = {"key": "value"}
            module = ExampleModule(config)
            assert module.config == config

        def test_process_valid_data(self):
            """Test processing dati validi."""
            module = ExampleModule({})
            data = {"ip": "192.168.1.1"}
            result = module.process(data)
            assert result is not None

### 📚 Documentazione

#### Aggiornare Documentazione

Quando aggiungi una nuova funzionalità:

1. Aggiorna `README.md` se necessario
2. Aggiorna `docs/COMMANDS.md` per nuovi comandi
3. Aggiorna `docs/ARCHITECTURE.md` per cambiamenti architetturali
4. Aggiorna `CHANGELOG.md` con le modifiche

#### Stile Documentazione

- Usa Markdown
- Includi esempi di codice
- Sii chiaro e conciso
- Usa diagrammi Mermaid quando utile

### 🔐 Segnalare Vulnerabilità di Sicurezza

Se trovi una vulnerabilità di sicurezza:

1. **NON** aprire una issue pubblica
2. Invia email a security@example.com
3. Includi:
    - Descrizione della vulnerabilità
    - Passi per riprodurla
    - Potenziale impatto
    - Suggerimenti per fix (se li hai)

Risponderemo entro 48 ore.

## 📜 Codice di Condotta

### I Nostri Impegni

- Creare un ambiente aperto e accogliente
- Rispettare tutti i contributori
- Accettare critiche costruttive
- Focalizzarsi su ciò che è meglio per la community

### Comportamenti Inaccettabili

- Trolling o commenti offensivi
- Attacchi personali o politici
- Pubblicazione di informazioni private
- Altri comportamenti non etici

## 📚 Risorse

- [Documentazione Completa](docs/)
- [Wiki del Progetto](https://192.168.1.195:3000/fabiopow/nanobot/wiki)
- [Issues](https://192.168.1.195:3000/fabiopow/nanobot/issues)

## 💬 Domande?

Non esitare a contattarci:
- Email: fabio@example.com
- Telegram: @fabiopow
- Issues: https://192.168.1.195:3000/fabiopow/nanobot/issues

---

Grazie per contribuire a rendere Nanobot SOC migliore! 🚀
