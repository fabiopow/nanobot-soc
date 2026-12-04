#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FASE 34.2 — Rules Engine (YARA + Sigma + IOC)
===============================================
Motore dedicato per:
- YARA rules: file/text scanning (regex fallback)
- Sigma rules: log/event analysis
- IOC database: indicator matching

Si integra nella dashboard /threat-hunt esistente.
NON duplica il Query Builder Custom (DSL) già presente.

Autore: Nanobot SOC Team
Versione: 1.0.0
"""

import json
import logging
import os
import re
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict, field

logger = logging.getLogger("nanobot.rules_engine")


# ============================================================
# CONFIGURATION
# ============================================================

RULES_DB = "data/rules_engine.db"
YARA_RULES_DIR = "data/hunting_rules/yara"
SIGMA_RULES_DIR = "data/hunting_rules/sigma"
IOC_DB = "data/ioc_database.json"


# ============================================================
# DATABASE
# ============================================================

def _init_rules_db():
    """Inizializza database rules engine"""
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect(RULES_DB)
    cursor = conn.cursor()
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS rule_scans (
            scan_id TEXT PRIMARY KEY,
            scan_type TEXT NOT NULL,
            rule_name TEXT,
            matched BOOLEAN,
            matches_count INTEGER DEFAULT 0,
            severity TEXT,
            mitre_techniques TEXT,
            timestamp TEXT,
            execution_time_ms REAL,
            description TEXT,
            full_result TEXT
        )
    """)
    
    conn.commit()
    conn.close()


_init_rules_db()


# ============================================================
# YARA ENGINE (regex fallback)
# ============================================================

class YaraEngine:
    """Motore YARA con parsing nativo e regex fallback"""
    
    def __init__(self):
        self.rules_dir = Path(YARA_RULES_DIR)
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        self.rules = {}  # name -> parsed rule dict
        self._load_all_rules()
    
    def _load_all_rules(self):
        """Carica tutte le regole .yar dalla directory"""
        for yar_file in self.rules_dir.glob("*.yar"):
            try:
                with open(yar_file) as f:
                    content = f.read()
                parsed = self._parse_yara_file(content, str(yar_file))
                for rule in parsed:
                    self.rules[rule["name"]] = rule
            except Exception as e:
                logger.error(f"[YARA] Error loading {yar_file}: {e}")
    
    def _parse_yara_file(self, content: str, source_file: str) -> List[Dict]:
        """Parsa file YARA ed estrae regole"""
        rules = []
        
        rule_pattern = re.compile(
            r'rule\s+(\w+)\s*(?::\s*([\w\s]+))?\s*\{(.*?)\}',
            re.DOTALL
        )
        
        for match in rule_pattern.finditer(content):
            name = match.group(1)
            tags = (match.group(2) or "").split()
            body = match.group(3)
            
            # Meta
            description = ""
            severity = "medium"
            mitre = []
            
            meta_match = re.search(r'meta:\s*(.*?)(?=strings:|condition:|\Z)', body, re.DOTALL)
            if meta_match:
                meta_text = meta_match.group(1)
                dm = re.search(r'description\s*=\s*"([^"]+)"', meta_text)
                if dm:
                    description = dm.group(1)
                sm = re.search(r'severity\s*=\s*"([^"]+)"', meta_text)
                if sm:
                    severity = sm.group(1)
                mm = re.search(r'mitre_attack\s*=\s*"([^"]+)"', meta_text)
                if mm:
                    mitre = [m.strip() for m in mm.group(1).split(',')]
            
            # Strings
            strings = []
            strings_match = re.search(r'strings:\s*(.*?)(?=condition:|\Z)', body, re.DOTALL)
            if strings_match:
                for sm in re.finditer(r'\$(\w+)\s*=\s*(.+?)(?=\n\s*\$|\n\s*condition:|\Z)', 
                                       strings_match.group(1), re.DOTALL):
                    str_val = sm.group(2).strip()
                    str_type = "text"
                    if str_val.startswith('{'):
                        str_type = "hex"
                    elif str_val.startswith('/'):
                        str_type = "regex"
                    strings.append({"id": sm.group(1), "pattern": str_val, "type": str_type})
            
            # Condition
            condition_match = re.search(r'condition:\s*(.+?)(?=\Z)', body, re.DOTALL)
            condition = condition_match.group(1).strip() if condition_match else "any of them"
            
            rules.append({
                "name": name,
                "description": description,
                "tags": tags,
                "strings": strings,
                "condition": condition,
                "severity": severity,
                "mitre_techniques": mitre,
                "source_file": source_file,
                "enabled": True
            })
        
        return rules
    
    def scan_file(self, file_path: str) -> List[Dict]:
        """Scansiona file con tutte le regole"""
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            content_text = content.decode('utf-8', errors='ignore')
        except Exception as e:
            return [{"error": f"Cannot read: {e}"}]
        
        return self._scan_content(content, content_text, file_path)
    
    def scan_text(self, text: str) -> List[Dict]:
        """Scansiona testo con tutte le regole"""
        return self._scan_content(text.encode('utf-8'), text, "inline_text")
    
    def scan_directory(self, dir_path: str, max_files: int = 100) -> List[Dict]:
        """Scansiona directory (max N file, <10MB ciascuno)"""
        all_matches = []
        scanned = 0
        
        for fp in Path(dir_path).rglob("*"):
            if scanned >= max_files:
                break
            if fp.is_file() and fp.stat().st_size < 10 * 1024 * 1024:
                matches = self.scan_file(str(fp))
                all_matches.extend(matches)
                scanned += 1
        
        return all_matches
    
    def _scan_content(self, content_bytes: bytes, content_text: str, source: str) -> List[Dict]:
        """Scansiona contenuto contro tutte le regole"""
        matches = []
        
        for rule in self.rules.values():
            if not rule.get("enabled"):
                continue
            
            matched_strings = []
            for s in rule["strings"]:
                if self._match_string(s, content_bytes, content_text):
                    matched_strings.append(s["id"])
            
            if not matched_strings:
                continue
            
            # Valuta condition
            if self._evaluate_condition(rule["condition"], matched_strings, rule["strings"]):
                matches.append({
                    "rule": rule["name"],
                    "description": rule["description"],
                    "severity": rule["severity"],
                    "mitre_techniques": rule["mitre_techniques"],
                    "matched_strings": matched_strings,
                    "source": source
                })
        
        return matches
    
    def _match_string(self, s: Dict, content_bytes: bytes, content_text: str) -> bool:
        """Testa un singolo string pattern"""
        pattern = s["pattern"]
        str_type = s["type"]
        
        try:
            if str_type == "text":
                clean = pattern.strip('"\'')
                return clean.encode('utf-8') in content_bytes
            elif str_type == "hex":
                hex_clean = pattern.strip('{}').replace(' ', '')
                try:
                    hex_bytes = bytes.fromhex(hex_clean)
                    return hex_bytes in content_bytes
                except:
                    return False
            elif str_type == "regex":
                regex_clean = pattern.strip('/')
                # Rimuovi flags YARA (es. /pattern/i)
                if regex_clean and regex_clean[-1] in 'imsx':
                    regex_clean = regex_clean[:-1]
                return bool(re.search(regex_clean, content_text, re.IGNORECASE))
        except Exception:
            pass
        return False
    
    def _evaluate_condition(self, condition: str, matched: List[str], all_strings: List[Dict]) -> bool:
        """Valuta condition YARA (semplificato)"""
        cond = condition.lower().strip()
        if "all of them" in cond:
            return len(matched) == len(all_strings)
        elif "any of them" in cond:
            return len(matched) >= 1
        elif re.match(r'(\d+)\s+of\s+them', cond):
            n = int(re.match(r'(\d+)', cond).group(1))
            return len(matched) >= n
        else:
            return len(matched) >= 1
    
    def get_rules(self) -> List[Dict]:
        return list(self.rules.values())
    
    def reload_rules(self):
        self.rules.clear()
        self._load_all_rules()


# ============================================================
# SIGMA ENGINE
# ============================================================

class SigmaEngine:
    """Motore Sigma per log/event analysis"""
    
    def __init__(self):
        self.rules_dir = Path(SIGMA_RULES_DIR)
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        self.rules = {}  # id -> rule dict
        self._load_all_rules()
    
    def _load_all_rules(self):
        """Carica tutte le regole .yml"""
        try:
            import yaml
        except ImportError:
            logger.error("[Sigma] PyYAML not installed")
            return
        
        for yml_file in self.rules_dir.glob("*.yml"):
            try:
                with open(yml_file) as f:
                    data = yaml.safe_load(f)
                if data and "detection" in data:
                    rule_id = data.get("id", yml_file.stem)
                    tags = data.get("tags", [])
                    mitre = [t.replace("attack.", "").upper() 
                             for t in tags if t.startswith("attack.t")]
                    
                    self.rules[rule_id] = {
                        "id": rule_id,
                        "title": data.get("title", "Untitled"),
                        "description": data.get("description", ""),
                        "status": data.get("status", "experimental"),
                        "level": data.get("level", "medium"),
                        "logsource": data.get("logsource", {}),
                        "detection": data.get("detection", {}),
                        "tags": tags,
                        "mitre_techniques": mitre,
                        "source_file": str(yml_file),
                        "enabled": True
                    }
            except Exception as e:
                logger.error(f"[Sigma] Error loading {yml_file}: {e}")
    
    def match_events(self, events: List[Dict]) -> List[Dict]:
        """Matcha eventi contro tutte le regole"""
        results = []
        
        for rule in self.rules.values():
            if not rule.get("enabled"):
                continue
            
            matching_events = []
            detection = rule["detection"]
            condition = detection.get("condition", "")
            
            # Raccogli tutte le selections (escluso 'condition')
            selections = {k: v for k, v in detection.items() 
                         if k != "condition" and isinstance(v, dict)}
            
            for event in events:
                matched_sels = []
                for sel_name, sel_fields in selections.items():
                    if self._event_matches_selection(event, sel_fields):
                        matched_sels.append(sel_name)
                
                if self._evaluate_condition(condition, matched_sels, selections):
                    matching_events.append(event)
            
            if matching_events:
                results.append({
                    "rule_id": rule["id"],
                    "title": rule["title"],
                    "description": rule["description"],
                    "level": rule["level"],
                    "mitre_techniques": rule["mitre_techniques"],
                    "matching_events": matching_events[:10],
                    "total_matches": len(matching_events)
                })
        
        return results
    
    def _event_matches_selection(self, event: Dict, selection: Dict) -> bool:
        """Verifica se evento matcha una selection Sigma"""
        for field_spec, expected in selection.items():
            base_field = field_spec.split('|')[0]
            modifiers = field_spec.split('|')[1:] if '|' in field_spec else []
            
            actual = self._get_nested(event, base_field)
            if actual is None:
                return False
            
            if isinstance(expected, list):
                if not any(self._compare(actual, exp, modifiers) for exp in expected):
                    return False
            else:
                if not self._compare(actual, expected, modifiers):
                    return False
        return True
    
    def _get_nested(self, obj: Dict, path: str) -> Any:
        """Get nested value"""
        current = obj
        for part in path.split('.'):
            if isinstance(current, dict):
                current = current.get(part)
            else:
                return None
        return current
    
    def _compare(self, actual: Any, expected: Any, modifiers: List[str]) -> bool:
        """Compara con modifiers"""
        a = str(actual).lower()
        e = str(expected).lower()
        
        if "contains" in modifiers:
            return e in a
        elif "startswith" in modifiers:
            return a.startswith(e)
        elif "endswith" in modifiers:
            return a.endswith(e)
        elif "re" in modifiers:
            try:
                return bool(re.search(expected, str(actual), re.IGNORECASE))
            except:
                return False
        else:
            return a == e
    
    def _evaluate_condition(self, condition: str, matched: List[str], selections: Dict) -> bool:
        """Valuta condition Sigma"""
        if not condition:
            return bool(matched)
        
        cond = condition.lower().strip()
        if "all of them" in cond:
            return len(matched) == len(selections)
        elif "1 of them" in cond:
            return len(matched) >= 1
        elif " and " in cond:
            parts = [p.strip() for p in cond.split(" and ")]
            return all(p in [m.lower() for m in matched] for p in parts)
        elif " or " in cond:
            parts = [p.strip() for p in cond.split(" or ")]
            return any(p in [m.lower() for m in matched] for p in parts)
        else:
            return cond in [m.lower() for m in matched]
    
    def get_rules(self) -> List[Dict]:
        return list(self.rules.values())
    
    def reload_rules(self):
        self.rules.clear()
        self._load_all_rules()


# ============================================================
# IOC ENGINE
# ============================================================

class IocEngine:
    """Database e motore di matching IOC"""
    
    def __init__(self):
        self.ioc_path = Path(IOC_DB)
        self.iocs = []
        self._load_iocs()
    
    def _load_iocs(self):
        """Carica IOC da file"""
        if not self.ioc_path.exists():
            self._create_defaults()
        
        try:
            with open(self.ioc_path) as f:
                data = json.load(f)
            self.iocs = data.get("iocs", [])
        except Exception as e:
            logger.error(f"[IOC] Load error: {e}")
            self.iocs = []
    
    def _create_defaults(self):
        """Crea IOC di esempio"""
        data = {
            "iocs": [
                {
                    "ioc_id": "ioc_001", "type": "ip", "value": "185.220.101.1",
                    "severity": "high", "source": "Tor Exit Node List",
                    "first_seen": "2026-01-01", "last_seen": "2026-09-01",
                    "tags": ["tor", "anonymizer"], "mitre_techniques": ["T1090"],
                    "confidence": 0.9, "expired": False
                },
                {
                    "ioc_id": "ioc_002", "type": "domain", "value": "evil.example.com",
                    "severity": "critical", "source": "Threat Intel Feed",
                    "first_seen": "2026-06-01", "last_seen": "2026-09-01",
                    "tags": ["c2", "malware"], "mitre_techniques": ["T1071"],
                    "confidence": 0.95, "expired": False
                },
                {
                    "ioc_id": "ioc_003", "type": "hash", 
                    "value": "d41d8cd98f00b204e9800998ecf8427e",
                    "severity": "medium", "source": "VirusTotal",
                    "first_seen": "2026-07-15", "last_seen": "2026-09-01",
                    "tags": ["suspicious", "empty_file"], "mitre_techniques": ["T1027"],
                    "confidence": 0.7, "expired": False
                },
                {
                    "ioc_id": "ioc_004", "type": "ip", "value": "91.219.237.229",
                    "severity": "high", "source": "Abuse.ch Feodo Tracker",
                    "first_seen": "2026-08-01", "last_seen": "2026-09-01",
                    "tags": ["botnet", "emotet"], "mitre_techniques": ["T1071", "T1059"],
                    "confidence": 0.92, "expired": False
                },
                {
                    "ioc_id": "ioc_005", "type": "domain", "value": "malware-c2.ru",
                    "severity": "critical", "source": "MISP Community",
                    "first_seen": "2026-05-01", "last_seen": "2026-09-01",
                    "tags": ["c2", "apt"], "mitre_techniques": ["T1071", "T1105"],
                    "confidence": 0.98, "expired": False
                }
            ],
            "updated_at": datetime.now().isoformat()
        }
        os.makedirs("data", exist_ok=True)
        with open(self.ioc_path, 'w') as f:
            json.dump(data, f, indent=2)
        self.iocs = data["iocs"]
    
    def _save(self):
        """Salva IOC"""
        data = {"iocs": self.iocs, "updated_at": datetime.now().isoformat()}
        with open(self.ioc_path, 'w') as f:
            json.dump(data, f, indent=2)
    
    def search_in_events(self, events: List[Dict]) -> List[Dict]:
        """Cerca IOC negli eventi"""
        matches = []
        for ioc in self.iocs:
            if ioc.get("expired"):
                continue
            for event in events:
                event_str = json.dumps(event).lower()
                if ioc["value"].lower() in event_str:
                    field = self._find_field(event, ioc["value"])
                    matches.append({
                        "ioc": ioc,
                        "event": event,
                        "matched_field": field
                    })
        return matches
    
    def search_in_text(self, text: str) -> List[Dict]:
        """Cerca IOC in un testo libero"""
        matches = []
        text_lower = text.lower()
        for ioc in self.iocs:
            if ioc.get("expired"):
                continue
            if ioc["value"].lower() in text_lower:
                matches.append(ioc)
        return matches
    
    def _find_field(self, event: Dict, value: str) -> str:
        """Trova campo che contiene il valore"""
        def search(d, prefix=""):
            for k, v in d.items():
                path = f"{prefix}.{k}" if prefix else k
                if isinstance(v, dict):
                    r = search(v, path)
                    if r:
                        return r
                elif isinstance(v, str) and value.lower() in v.lower():
                    return path
            return None
        return search(event) or "unknown"
    
    def add_ioc(self, ioc_data: Dict) -> Dict:
        """Aggiungi nuovo IOC"""
        new_ioc = {
            "ioc_id": ioc_data.get("ioc_id", f"ioc_{uuid.uuid4().hex[:8]}"),
            "type": ioc_data.get("type", "ip"),
            "value": ioc_data.get("value", ""),
            "severity": ioc_data.get("severity", "medium"),
            "source": ioc_data.get("source", "manual"),
            "first_seen": ioc_data.get("first_seen", datetime.now().strftime("%Y-%m-%d")),
            "last_seen": ioc_data.get("last_seen", datetime.now().strftime("%Y-%m-%d")),
            "tags": ioc_data.get("tags", []),
            "mitre_techniques": ioc_data.get("mitre_techniques", []),
            "confidence": ioc_data.get("confidence", 1.0),
            "expired": False
        }
        self.iocs.append(new_ioc)
        self._save()
        return new_ioc
    
    def delete_ioc(self, ioc_id: str) -> bool:
        """Elimina IOC"""
        before = len(self.iocs)
        self.iocs = [i for i in self.iocs if i["ioc_id"] != ioc_id]
        if len(self.iocs) < before:
            self._save()
            return True
        return False
    
    def get_iocs(self) -> List[Dict]:
        return self.iocs


# ============================================================
# RULES ENGINE MANAGER
# ============================================================

class RulesEngine:
    """Gestore principale: coordina YARA, Sigma, IOC"""
    
    def __init__(self):
        self.yara = YaraEngine()
        self.sigma = SigmaEngine()
        self.ioc = IocEngine()
    
    def run_scan(self, scan_type: str, target: str = None,
                 text: str = None, hours: int = 24) -> Dict:
        """
        Esegue scan.
        
        scan_type: "yara_file", "yara_text", "yara_dir", "sigma", "ioc", "full"
        """
        scan_id = f"scan_{uuid.uuid4().hex[:12]}"
        start = datetime.now()
        
        try:
            if scan_type == "yara_file":
                return self._yara_file_scan(scan_id, target or "/etc/hosts", start)
            elif scan_type == "yara_text":
                return self._yara_text_scan(scan_id, text or "", start)
            elif scan_type == "yara_dir":
                return self._yara_dir_scan(scan_id, target or "/etc", start)
            elif scan_type == "sigma":
                return self._sigma_scan(scan_id, hours, start)
            elif scan_type == "ioc":
                return self._ioc_scan(scan_id, hours, start)
            elif scan_type == "ioc_text":
                return self._ioc_text_scan(scan_id, text or "", start)
            elif scan_type == "full":
                return self._full_scan(scan_id, target, text, hours, start)
            else:
                raise ValueError(f"Unknown scan type: {scan_type}")
        except Exception as e:
            elapsed = (datetime.now() - start).total_seconds() * 1000
            return {
                "scan_id": scan_id, "scan_type": scan_type,
                "matched": False, "matches": [],
                "severity": "low", "error": str(e),
                "execution_time_ms": elapsed,
                "timestamp": datetime.now().isoformat()
            }
    
    def _yara_file_scan(self, scan_id, target, start):
        matches = self.yara.scan_file(target)
        return self._build_result(scan_id, "yara_file", f"YARA file: {target}",
                                   matches, start)
    
    def _yara_text_scan(self, scan_id, text, start):
        matches = self.yara.scan_text(text)
        return self._build_result(scan_id, "yara_text", "YARA text scan",
                                   matches, start)
    
    def _yara_dir_scan(self, scan_id, target, start):
        matches = self.yara.scan_directory(target)
        return self._build_result(scan_id, "yara_dir", f"YARA dir: {target}",
                                   matches, start)
    
    def _sigma_scan(self, scan_id, hours, start):
        events = self._load_events(hours)
        matches = self.sigma.match_events(events)
        return self._build_result(scan_id, "sigma", f"Sigma: {hours}h events ({len(events)} events)",
                                   matches, start)
    
    def _ioc_scan(self, scan_id, hours, start):
        events = self._load_events(hours)
        matches = self.ioc.search_in_events(events)
        return self._build_result(scan_id, "ioc", f"IOC: {hours}h events ({len(events)} events)",
                                   matches, start)
    
    def _ioc_text_scan(self, scan_id, text, start):
        matches = self.ioc.search_in_text(text)
        return self._build_result(scan_id, "ioc_text", "IOC text scan",
                                   matches, start)
    
    def _full_scan(self, scan_id, target, text, hours, start):
        sub_results = []
        
        # YARA su target
        if target and os.path.exists(target):
            if os.path.isdir(target):
                yara_matches = self.yara.scan_directory(target)
            else:
                yara_matches = self.yara.scan_file(target)
            sub_results.append({"engine": "YARA", "matches": yara_matches})
        
        # YARA su text
        if text:
            yara_text = self.yara.scan_text(text)
            sub_results.append({"engine": "YARA_text", "matches": yara_text})
        
        # Sigma
        events = self._load_events(hours)
        sigma_matches = self.sigma.match_events(events)
        sub_results.append({"engine": "Sigma", "matches": sigma_matches})
        
        # IOC
        ioc_matches = self.ioc.search_in_events(events)
        sub_results.append({"engine": "IOC", "matches": ioc_matches})
        
        # Combina
        all_matches = []
        for sr in sub_results:
            for m in sr["matches"]:
                m["_engine"] = sr["engine"]
                all_matches.append(m)
        
        return self._build_result(scan_id, "full", "Full scan (YARA+Sigma+IOC)",
                                   all_matches, start, sub_results=sub_results)
    
    def _load_events(self, hours: int) -> List[Dict]:
        """Carica eventi recenti"""
        try:
            from modules.intelligence import load_events
            return load_events(hours=hours, limit=2000)
        except Exception as e:
            logger.warning(f"[RulesEngine] Load events: {e}")
            return []
    
    def _build_result(self, scan_id, scan_type, description, matches, start,
                      sub_results=None):
        """Costruisce risultato standard"""
        elapsed = (datetime.now() - start).total_seconds() * 1000
        
        # Calcola severity max
        max_sev = "low"
        mitre = set()
        
        for m in matches:
            sev = m.get("severity") or m.get("level") or \
                  (m.get("ioc", {}).get("severity") if isinstance(m.get("ioc"), dict) else "low")
            if sev == "critical":
                max_sev = "critical"
            elif sev == "high" and max_sev not in ("critical",):
                max_sev = "high"
            elif sev == "medium" and max_sev not in ("critical", "high"):
                max_sev = "medium"
            
            techs = m.get("mitre_techniques") or \
                    (m.get("ioc", {}).get("mitre_techniques", []) if isinstance(m.get("ioc"), dict) else [])
            mitre.update(techs)
        
        result = {
            "scan_id": scan_id,
            "scan_type": scan_type,
            "description": description,
            "matched": len(matches) > 0,
            "matches_count": len(matches),
            "matches": matches[:50],
            "severity": max_sev,
            "mitre_techniques": list(mitre),
            "execution_time_ms": elapsed,
            "timestamp": datetime.now().isoformat()
        }
        
        if sub_results:
            result["sub_results"] = [{
                "engine": sr["engine"],
                "matches_count": len(sr["matches"])
            } for sr in sub_results]
        
        # Salva su DB
        self._save_scan(result)
        
        return result
    
    def _save_scan(self, result: Dict):
        """Salva risultato scan su DB"""
        try:
            conn = sqlite3.connect(RULES_DB)
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO rule_scans 
                (scan_id, scan_type, rule_name, matched, matches_count, severity,
                 mitre_techniques, timestamp, execution_time_ms, description, full_result)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                result["scan_id"], result["scan_type"], result["description"],
                1 if result["matched"] else 0, result["matches_count"],
                result["severity"], json.dumps(result["mitre_techniques"]),
                result["timestamp"], result["execution_time_ms"],
                result["description"], json.dumps(result)
            ))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"[RulesEngine] Save error: {e}")
    
    def get_scan_history(self, limit: int = 20) -> List[Dict]:
        """Storico scan"""
        conn = sqlite3.connect(RULES_DB)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM rule_scans ORDER BY timestamp DESC LIMIT ?", (limit,))
        rows = [dict(r) for r in cursor.fetchall()]
        conn.close()
        return rows
    
    def get_stats(self) -> Dict:
        """Statistiche"""
        conn = sqlite3.connect(RULES_DB)
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) FROM rule_scans")
        total = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM rule_scans WHERE matched = 1")
        threats = cursor.fetchone()[0]
        
        conn.close()
        
        return {
            "total_scans": total,
            "threats_found": threats,
            "yara_rules_count": len(self.yara.rules),
            "sigma_rules_count": len(self.sigma.rules),
            "iocs_count": len(self.ioc.iocs)
        }


# ============================================================
# SINGLETON
# ============================================================

_engine = None

def get_rules_engine() -> RulesEngine:
    global _engine
    if _engine is None:
        _engine = RulesEngine()
    return _engine
