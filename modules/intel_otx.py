from config import API_KEYS_PATH
# /opt/nanobot/modules/intel_otx.py
import json
from modules.secret_loader import get_secret
import os
import time
import ipaddress
import requests

CACHE_PATH = "/opt/nanobot/data/otx_cache.json"
CACHE_TTL = 3600  # 1h


class OTXClient:
    def __init__(self):
        self.api_key = self._load_api_key()
        self.base_url = "https://otx.alienvault.com/api/v1"
        self.session = requests.Session()
        if self.api_key:
            self.session.headers.update({"X-OTX-API-KEY": self.api_key})

    def _load_api_key(self):
        try:
            with open(API_KEYS_PATH, "r") as f:
                data = json.load(f)
            return data.get("otx")
        except Exception:
            return None

    # ---------------- CACHE ----------------
    def _load_cache(self):
        if not os.path.exists(CACHE_PATH):
            return {}
        try:
            with open(CACHE_PATH, "r") as f:
                return json.load(f)
        except Exception:
            return {}

    def _save_cache(self, cache):
        try:
            os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
            with open(CACHE_PATH, "w") as f:
                json.dump(cache, f)
        except Exception:
            pass

    def _get_cached(self, ioc):
        cache = self._load_cache()
        entry = cache.get(ioc)
        if not entry:
            return None
        if time.time() - entry.get("ts", 0) > CACHE_TTL:
            return None
        return entry.get("data")

    def _set_cached(self, ioc, data):
        cache = self._load_cache()
        
        # Protezione anti-gonfiamento della cache (Evita file JSON giganti)
        if len(cache) > 500:
            # Rimuove l'elemento più vecchio o svuota i record scaduti
            now = time.time()
            cache = {k: v for k, v in cache.items() if now - v.get("ts", 0) < CACHE_TTL}
            if len(cache) > 500: # Se è ancora troppo grande, svuota di forza
                cache.clear()
                
        cache[ioc] = {"ts": time.time(), "data": data}
        self._save_cache(cache)

    # ---------------- IOC TYPE ----------------
    def _detect_ioc_type(self, value):
        # IP?
        try:
            ipaddress.ip_address(value)
            return "ip"
        except ValueError:
            pass

        # Hash?
        v = value.lower()
        if all(c in "0123456789abcde" for c in v):
            if len(v) in (32, 40, 64):
                return "hash"

        # Domain (grezzo, ma sufficiente)
        if "." in value and " " not in value and "/" not in value:
            return "domain"

        return "unknown"

    # ---------------- API CALLS ----------------
    def _get(self, path):
        if not self.api_key:
            return {"error": "OTX API key non configurata."}
        url = f"{self.base_url}{path}"
        try:
            r = self.session.get(url, timeout=10)
            r.raise_for_status()
            return r.json()
        except Exception as e:
            return {"error": f"Errore OTX: {str(e)[:80]}"}

    def _lookup_ip(self, ip):
        return self._get(f"/indicators/IPv4/{ip}/general")

    def _lookup_domain(self, domain):
        return self._get(f"/indicators/domain/{domain}/general")

    def _lookup_hash(self, h):
        # File hash
        return self._get(f"/indicators/file/{h}/general")

    # ---------------- PUBLIC API ----------------
    def lookup_ioc(self, ioc):
        """
        Ritorna un dizionario normalizzato con:
        {
          "type": "ip|domain|hash|unknown",
          "pulse_count": int,
          "pulses": [ { "name": ..., "id": ..., "tags": [...], "references": [...] } ],
          "indicator": ioc,
          "error": optional
        }
        """
        cached = self._get_cached(ioc)
        if cached:
            return cached

        ioc_type = self._detect_ioc_type(ioc)
        if ioc_type == "ip":
            raw = self._lookup_ip(ioc)
        elif ioc_type == "domain":
            raw = self._lookup_domain(ioc)
        elif ioc_type == "hash":
            raw = self._lookup_hash(ioc)
        else:
            data = {
                "type": "unknown",
                "indicator": ioc,
                "pulse_count": 0,
                "pulses": [],
                "error": "Tipo IOC non riconosciuto (IP/Domain/Hash)."
            }
            self._set_cached(ioc, data)
            return data

        if isinstance(raw, dict) and "error" in raw:
            data = {
                "type": ioc_type,
                "indicator": ioc,
                "pulse_count": 0,
                "pulses": [],
                "error": raw["error"],
            }
            self._set_cached(ioc, data)
            return data

        pulses = []
        for p in raw.get("pulse_info", {}).get("pulses", []):
            pulses.append({
                "name": p.get("name"),
                "id": p.get("id"),
                "tags": p.get("tags", []),
                "references": p.get("references", []),
                "author_name": p.get("author_name"),
                "created": p.get("created"),
            })

        data = {
            "type": ioc_type,
            "indicator": ioc,
            "pulse_count": len(pulses),
            "pulses": pulses,
        }
        self._set_cached(ioc, data)
        return data

    def format_summary(self, ioc):
        """
        Ritorna una stringa pronta per Telegram con il riassunto OTX.
        """
        info = self.lookup_ioc(ioc)

        if info.get("error"):
            return f"🛰️ **OTX AlienVault**\n`{ioc}` → {info['error']}"

        if info["pulse_count"] == 0:
            return f"🛰️ **OTX AlienVault**\n`{ioc}` → Nessun pulse associato."

        lines = []
        lines.append("🛰️ **OTX AlienVault — Threat Intelligence**")
        lines.append(f"🔎 IOC: `{info['indicator']}` ({info['type']})")
        lines.append(f"📡 Pulse rilevati: **{info['pulse_count']}**")
        lines.append("")

        max_pulses = 5
        for p in info["pulses"][:max_pulses]:
            name = p.get("name") or "Pulse senza nome"
            tags = ", ".join(p.get("tags", [])) if p.get("tags") else "Nessun tag"
            lines.append(f"• **{name}**")
            lines.append(f"   └ Tags: _{tags}_")

        if info["pulse_count"] > max_pulses:
            lines.append(f"\n…e altri {info['pulse_count'] - max_pulses} pulse.")

        lines.append("\n💡 Suggerimento: usa questi pulse per arricchire MITRE, campagne e Story Mode.")
        return "\n".join(lines)


# Helper rapido per altri moduli
def otx_enrich(ioc: str) -> str:
    """
    Funzione helper da usare in /osintip, /intel, /incident ai, ecc.
    Ritorna una stringa formattata.
    """
    client = OTXClient()
    return client.format_summary(ioc)
