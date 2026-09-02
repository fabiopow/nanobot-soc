#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FASE 32 — Extended Detection Graph Engine
==========================================
Costruisce un grafo di correlazione multi-sorgente per rilevare
pattern di attacco avanzati (lateral movement, C2, data exfiltration).

Autore: Nanobot SOC Team
Versione: 1.0.0
"""

import json
import sqlite3
import time
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Set
from collections import defaultdict
from dataclasses import dataclass, asdict
from enum import Enum

logger = logging.getLogger("nanobot.detection_graph")


# ============================================================
# DATA MODELS
# ============================================================

class NodeType(Enum):
    """Tipi di nodo nel grafo"""
    IP = "ip"
    HOST = "host"
    USER = "user"
    DOMAIN = "domain"
    PROCESS = "process"
    FILE = "file"
    URL = "url"


class EdgeType(Enum):
    """Tipi di relazione tra nodi"""
    COMMUNICATION = "communication"      # IP → IP
    AUTHENTICATION = "authentication"    # User → Host
    PROCESS_EXEC = "process_exec"        # Process → Host
    DNS_QUERY = "dns_query"              # Host → Domain
    FILE_ACCESS = "file_access"          # Process → File
    HTTP_REQUEST = "http_request"        # Host → URL
    PARENT_CHILD = "parent_child"        # Process → Process


class ThreatPattern(Enum):
    """Pattern di minaccia rilevabili"""
    LATERAL_MOVEMENT = "lateral_movement"
    C2_COMMUNICATION = "c2_communication"
    DATA_EXFILTRATION = "data_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PERSISTENCE = "persistence"
    CREDENTIAL_ACCESS = "credential_access"
    COMMAND_CONTROL = "command_control"


@dataclass
class GraphNode:
    """Nodo del grafo"""
    id: str
    node_type: NodeType
    label: str
    properties: Dict
    severity: float = 0.0
    first_seen: str = None
    last_seen: str = None
    event_count: int = 0


@dataclass
class GraphEdge:
    """Arco del grafo"""
    source_id: str
    target_id: str
    edge_type: EdgeType
    properties: Dict
    weight: float = 1.0
    timestamp: str = None


@dataclass
class ThreatAlert:
    """Alert di minaccia rilevata"""
    pattern_type: ThreatPattern
    severity: float
    confidence: float
    involved_nodes: List[str]
    description: str
    mitre_technique: str
    timestamp: str


# ============================================================
# DETECTION GRAPH ENGINE
# ============================================================

class DetectionGraphEngine:
    """
    Engine principale per Extended Detection Graph.
    Costruisce e analizza il grafo di correlazione.
    """

    def __init__(self, db_path: str = "data/detection_graph.db"):
        self.db_path = db_path
        self.nodes: Dict[str, GraphNode] = {}
        self.edges: List[GraphEdge] = []
        self.threats: List[ThreatAlert] = []
        self._init_db()

    def _init_db(self):
        """Inizializza database SQLite"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Tabella nodi
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS graph_nodes (
                id TEXT PRIMARY KEY,
                node_type TEXT NOT NULL,
                label TEXT NOT NULL,
                properties TEXT,
                severity REAL DEFAULT 0,
                first_seen TEXT,
                last_seen TEXT,
                event_count INTEGER DEFAULT 0
            )
        """)

        # Tabella archi
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS graph_edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                edge_type TEXT NOT NULL,
                properties TEXT,
                weight REAL DEFAULT 1,
                timestamp TEXT,
                FOREIGN KEY (source_id) REFERENCES graph_nodes(id),
                FOREIGN KEY (target_id) REFERENCES graph_nodes(id)
            )
        """)

        # Tabella threats
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS threat_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern_type TEXT NOT NULL,
                severity REAL NOT NULL,
                confidence REAL NOT NULL,
                involved_nodes TEXT,
                description TEXT,
                mitre_technique TEXT,
                timestamp TEXT
            )
        """)

        conn.commit()
        conn.close()
        logger.info("[DetectionGraph] Database inizializzato")

    # ============================================================
    # GRAPH CONSTRUCTION
    # ============================================================

    def build_graph(self, hours: int = 24) -> Dict:
        """
        Costruisce il grafo da eventi multi-sorgente.

        Args:
            hours: Finestra temporale in ore

        Returns:
            Dict con statistiche del grafo
        """
        logger.info(f"[DetectionGraph] Costruzione grafo (ultime {hours}h)")

        # Reset grafo in memoria
        self.nodes = {}
        self.edges = []
        self.threats = []

        # Carica eventi da sorgenti multiple
        events = self._load_events_multi_source(hours)

        # Costruisci nodi e archi
        for event in events:
            self._process_event(event)

        # Rileva pattern di minaccia
        self._detect_threat_patterns()

        # Salva su database
        self._persist_graph()

        stats = {
            "nodes": len(self.nodes),
            "edges": len(self.edges),
            "threats": len(self.threats),
            "events_processed": len(events)
        }

        logger.info(f"[DetectionGraph] Grafo costruito: {stats}")
        return stats

    def _load_events_multi_source(self, hours: int) -> List[Dict]:
        """
        Carica eventi da multiple sorgenti.
        Integra con moduli esistenti (correlation_engine, intelligence, ecc.)
        """
        events = []
        time_threshold = datetime.now() - timedelta(hours=hours)

        # 1. Eventi Suricata (network)
        try:
            from modules.intelligence import load_events
            suricata_events = load_events(hours=hours, limit=10000)
            for evt in suricata_events:
                events.append({
                    "source": "suricata",
                    "timestamp": evt.get("ts", datetime.now().isoformat()),
                    "event_type": evt.get("event_type", "alert"),
                    "src_ip": evt.get("src_ip"),
                    "dest_ip": evt.get("dest_ip"),
                    "src_port": evt.get("src_port"),
                    "dest_port": evt.get("dest_port"),
                    "protocol": evt.get("protocol"),
                    "signature": evt.get("signature", ""),
                    "severity": evt.get("severity", "low")
                })
        except Exception as e:
            logger.warning(f"[DetectionGraph] Errore caricamento Suricata: {e}")

        # 2. Eventi Sysmon (process, file, auth)
        try:
            # Integra con modulo sysmon se esiste
            from modules.sysmon_parser import load_sysmon_events
            sysmon_events = load_sysmon_events(hours=hours)
            for evt in sysmon_events:
                events.append({
                    "source": "sysmon",
                    "timestamp": evt.get("timestamp"),
                    "event_type": evt.get("event_type"),
                    "process_name": evt.get("process_name"),
                    "parent_process": evt.get("parent_process"),
                    "user": evt.get("user"),
                    "host": evt.get("host"),
                    "file_path": evt.get("file_path")
                })
        except Exception:
            pass

        # 3. Eventi Wazuh (se disponibile)
        try:
            from modules.wazuh_client import load_wazuh_events
            wazuh_events = load_wazuh_events(hours=hours)
            events.extend(wazuh_events)
        except Exception:
            pass

        logger.info(f"[DetectionGraph] Caricati {len(events)} eventi multi-sorgente")
        return events

    def _process_event(self, event: Dict):
        """Processa un singolo evento e aggiorna il grafo"""
        source = event.get("source", "unknown")
        timestamp = event.get("timestamp", datetime.now().isoformat())

        if source == "suricata":
            self._process_network_event(event, timestamp)
        elif source == "sysmon":
            self._process_sysmon_event(event, timestamp)
        elif source == "wazuh":
            self._process_wazuh_event(event, timestamp)

    def _process_network_event(self, event: Dict, timestamp: str):
        """Processa evento di rete (Suricata)"""
        src_ip = event.get("src_ip")
        dest_ip = event.get("dest_ip")

        if not src_ip or not dest_ip:
            return

        # Crea nodi IP
        src_node = self._get_or_create_node(
            node_id=f"ip_{src_ip}",
            node_type=NodeType.IP,
            label=src_ip,
            properties={"source": "network"}
        )

        dest_node = self._get_or_create_node(
            node_id=f"ip_{dest_ip}",
            node_type=NodeType.IP,
            label=dest_ip,
            properties={"source": "network"}
        )

        # Crea arco comunicazione
        edge = GraphEdge(
            source_id=src_node.id,
            target_id=dest_node.id,
            edge_type=EdgeType.COMMUNICATION,
            properties={
                "protocol": event.get("protocol"),
                "dest_port": event.get("dest_port"),
                "signature": event.get("signature"),
                "severity": event.get("severity")
            },
            timestamp=timestamp
        )
        self.edges.append(edge)

        # Aggiorna statistiche nodi
        src_node.event_count += 1
        dest_node.event_count += 1
        src_node.last_seen = timestamp
        dest_node.last_seen = timestamp

    def _process_sysmon_event(self, event: Dict, timestamp: str):
        """Processa evento Sysmon (process, auth, file)"""
        host = event.get("host", "unknown")
        user = event.get("user")
        process = event.get("process_name")

        # Crea nodo host
        host_node = self._get_or_create_node(
            node_id=f"host_{host}",
            node_type=NodeType.HOST,
            label=host,
            properties={"source": "sysmon"}
        )

        # Crea nodo user se presente
        if user:
            user_node = self._get_or_create_node(
                node_id=f"user_{user}",
                node_type=NodeType.USER,
                label=user,
                properties={"source": "sysmon"}
            )
            # Arco autenticazione
            self.edges.append(GraphEdge(
                source_id=user_node.id,
                target_id=host_node.id,
                edge_type=EdgeType.AUTHENTICATION,
                properties={"event_type": event.get("event_type")},
                timestamp=timestamp
            ))

        # Crea nodo process se presente
        if process:
            process_node = self._get_or_create_node(
                node_id=f"process_{process}",
                node_type=NodeType.PROCESS,
                label=process,
                properties={"source": "sysmon"}
            )
            # Arco esecuzione processo
            self.edges.append(GraphEdge(
                source_id=process_node.id,
                target_id=host_node.id,
                edge_type=EdgeType.PROCESS_EXEC,
                properties={"parent": event.get("parent_process")},
                timestamp=timestamp
            ))

    def _process_wazuh_event(self, event: Dict, timestamp: str):
        """Processa evento Wazuh"""
        # Implementazione simile a Sysmon
        pass

    def _get_or_create_node(self, node_id: str, node_type: NodeType, 
                           label: str, properties: Dict) -> GraphNode:
        """Ottiene o crea un nodo nel grafo"""
        if node_id not in self.nodes:
            self.nodes[node_id] = GraphNode(
                id=node_id,
                node_type=node_type,
                label=label,
                properties=properties,
                first_seen=datetime.now().isoformat()
            )
        return self.nodes[node_id]

    # ============================================================
    # THREAT DETECTION
    # ============================================================

    def _detect_threat_patterns(self):
        """Rileva pattern di minaccia nel grafo"""
        logger.info("[DetectionGraph] Rilevamento pattern di minaccia")

        self._detect_lateral_movement()
        self._detect_c2_communication()
        self._detect_data_exfiltration()
        self._detect_privilege_escalation()

    def _detect_lateral_movement(self):
        """
        Rileva lateral movement: IP esterno → Host A → Host B
        Pattern: comunicazione tra host interni dopo accesso esterno
        """
        # Trova host interni connessi a IP esterni
        internal_hosts = set()
        external_access = {}

        for edge in self.edges:
            if edge.edge_type == EdgeType.COMMUNICATION:
                src = self.nodes.get(edge.source_id)
                dst = self.nodes.get(edge.target_id)
                if src and dst:
                    # Identifica IP interni vs esterni
                    src_internal = self._is_internal_ip(src.label)
                    dst_internal = self._is_internal_ip(dst.label)

                    if src_internal and not dst_internal:
                        internal_hosts.add(src.label)
                    elif not src_internal and dst_internal:
                        external_access[dst.label] = src.label

        # Cerca host interni che comunicano tra loro
        for host in internal_hosts:
            connected_hosts = self._get_connected_hosts(host)
            if len(connected_hosts) > 2:  # Soglia: più di 2 host connessi
                self.threats.append(ThreatAlert(
                    pattern_type=ThreatPattern.LATERAL_MOVEMENT,
                    severity=8.5,
                    confidence=0.75,
                    involved_nodes=[host] + connected_hosts[:5],
                    description=f"Lateral movement sospetto: {host} connesso a {len(connected_hosts)} host interni",
                    mitre_technique="T1021 - Remote Services",
                    timestamp=datetime.now().isoformat()
                ))

    def _detect_c2_communication(self):
        """
        Rileva comunicazione C2: pattern beaconing, domain generation
        """
        # Raggruppa comunicazioni per IP destinazione
        dest_stats = defaultdict(list)

        for edge in self.edges:
            if edge.edge_type == EdgeType.COMMUNICATION:
                dest = self.nodes.get(edge.target_id)
                if dest and not self._is_internal_ip(dest.label):
                    dest_stats[dest.label].append(edge)

        # Analizza pattern di comunicazione
        for dest_ip, edges in dest_stats.items():
            if len(edges) >= 5:  # Comunicazioni ripetute
                # Verifica periodicità (beaconing)
                timestamps = [e.timestamp for e in edges if e.timestamp]
                if self._check_periodicity(timestamps):
                    self.threats.append(ThreatAlert(
                        pattern_type=ThreatPattern.C2_COMMUNICATION,
                        severity=9.0,
                        confidence=0.80,
                        involved_nodes=[dest_ip],
                        description=f"Comunicazione C2 sospetta verso {dest_ip}: {len(edges)} connessioni periodiche",
                        mitre_technique="T1071 - Application Layer Protocol",
                        timestamp=datetime.now().isoformat()
                    ))

    def _detect_data_exfiltration(self):
        """
        Rileva data exfiltration: grandi volumi di traffico verso esterno
        """
        # Analizza volumi di traffico per destinazione esterna
        for edge in self.edges:
            if edge.edge_type == EdgeType.COMMUNICATION:
                src = self.nodes.get(edge.source_id)
                dst = self.nodes.get(edge.target_id)
                if src and dst:
                    if self._is_internal_ip(src.label) and not self._is_internal_ip(dst.label):
                        # Verifica volume traffico (da properties)
                        bytes_sent = edge.properties.get("bytes_sent", 0)
                        if bytes_sent > 100 * 1024 * 1024:  # > 100 MB
                            self.threats.append(ThreatAlert(
                                pattern_type=ThreatPattern.DATA_EXFILTRATION,
                                severity=9.5,
                                confidence=0.85,
                                involved_nodes=[src.label, dst.label],
                                description=f"Data exfiltration sospetta: {src.label} → {dst.label} ({bytes_sent / 1024 / 1024:.1f} MB)",
                                mitre_technique="T1041 - Exfiltration Over C2 Channel",
                                timestamp=datetime.now().isoformat()
                            ))

    def _detect_privilege_escalation(self):
        """
        Rileva privilege escalation: processi sospetti con privilegi elevati
        """
        # Cerca processi con pattern sospetti
        suspicious_processes = ["cmd.exe", "powershell.exe", "bash", "nc", "netcat"]
        for node in self.nodes.values():
            if node.node_type == NodeType.PROCESS:
                if any(susp in node.label.lower() for susp in suspicious_processes):
                    # Verifica se eseguito da utente privilegiato
                    # (logica da implementare con dati Sysmon)
                    pass

    # ============================================================
    # HELPER METHODS
    # ============================================================

    def _is_internal_ip(self, ip: str) -> bool:
        """Verifica se un IP è interno (RFC 1918)"""
        internal_prefixes = ["192.168.", "10.", "172.16.", "172.17.", "172.18.",
                           "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                           "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                           "172.29.", "172.30.", "172.31."]
        return any(ip.startswith(prefix) for prefix in internal_prefixes)

    def _get_connected_hosts(self, host_ip: str) -> List[str]:
        """Ottiene lista di host connessi a un host"""
        connected = []
        for edge in self.edges:
            if edge.edge_type == EdgeType.COMMUNICATION:
                src = self.nodes.get(edge.source_id)
                dst = self.nodes.get(edge.target_id)
                if src and dst:
                    if src.label == host_ip and self._is_internal_ip(dst.label):
                        connected.append(dst.label)
                    elif dst.label == host_ip and self._is_internal_ip(src.label):
                        connected.append(src.label)
        return list(set(connected))

    def _check_periodicity(self, timestamps: List[str], threshold_seconds: int = 300) -> bool:
        """Verifica se i timestamp mostrano periodicità (beaconing)"""
        if len(timestamps) < 3:
            return False

        try:
            times = [datetime.fromisoformat(ts.replace('Z', '+00:00')) for ts in timestamps]
            times.sort()
            intervals = [(times[i+1] - times[i]).total_seconds() for i in range(len(times)-1)]

            # Verifica se intervalli sono simili (beaconing)
            if intervals:
                avg_interval = sum(intervals) / len(intervals)
                variance = sum((x - avg_interval) ** 2 for x in intervals) / len(intervals)
                return variance < threshold_seconds  # Bassa varianza = periodico
        except:
            pass

        return False

    # ============================================================
    # PERSISTENCE
    # ============================================================

    def _persist_graph(self):
        """Salva il grafo su database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Salva nodi
        for node in self.nodes.values():
            cursor.execute("""
                INSERT OR REPLACE INTO graph_nodes 
                (id, node_type, label, properties, severity, first_seen, last_seen, event_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                node.id,
                node.node_type.value,
                node.label,
                json.dumps(node.properties),
                node.severity,
                node.first_seen,
                node.last_seen,
                node.event_count
            ))

        # Salva archi
        for edge in self.edges:
            cursor.execute("""
                INSERT INTO graph_edges 
                (source_id, target_id, edge_type, properties, weight, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                edge.source_id,
                edge.target_id,
                edge.edge_type.value,
                json.dumps(edge.properties),
                edge.weight,
                edge.timestamp
            ))

        # Salva threats
        for threat in self.threats:
            cursor.execute("""
                INSERT INTO threat_alerts 
                (pattern_type, severity, confidence, involved_nodes, description, mitre_technique, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                threat.pattern_type.value,
                threat.severity,
                threat.confidence,
                json.dumps(threat.involved_nodes),
                threat.description,
                threat.mitre_technique,
                threat.timestamp
            ))

        conn.commit()
        conn.close()
        logger.info(f"[DetectionGraph] Grafo persistito: {len(self.nodes)} nodi, {len(self.edges)} archi, {len(self.threats)} threats")

    # ============================================================
    # QUERY METHODS
    # ============================================================

    def get_graph_data(self) -> Dict:
        """Ritorna dati del grafo per visualizzazione"""
        return {
            "nodes": [
                {
                    "id": node.id,
                    "type": node.node_type.value,
                    "label": node.label,
                    "severity": node.severity,
                    "event_count": node.event_count,
                    "properties": node.properties
                }
                for node in self.nodes.values()
            ],
            "edges": [
                {
                    "source": edge.source_id,
                    "target": edge.target_id,
                    "type": edge.edge_type.value,
                    "weight": edge.weight,
                    "properties": edge.properties
                }
                for edge in self.edges
            ]
        }

    def get_threats(self, min_severity: float = 0.0) -> List[Dict]:
        """Ritorna threat alerts filtrate per severity"""
        return [
            {
                "pattern": t.pattern_type.value,
                "severity": t.severity,
                "confidence": t.confidence,
                "nodes": t.involved_nodes,
                "description": t.description,
                "mitre": t.mitre_technique,
                "timestamp": t.timestamp
            }
            for t in self.threats
            if t.severity >= min_severity
        ]

    def get_node_details(self, node_id: str) -> Optional[Dict]:
        """Ritorna dettagli di un nodo specifico"""
        node = self.nodes.get(node_id)
        if not node:
            return None

        # Trova archi collegati
        connected_edges = [
            {
                "source": e.source_id,
                "target": e.target_id,
                "type": e.edge_type.value,
                "properties": e.properties
            }
            for e in self.edges
            if e.source_id == node_id or e.target_id == node_id
        ]

        return {
            "node": {
                "id": node.id,
                "type": node.node_type.value,
                "label": node.label,
                "severity": node.severity,
                "event_count": node.event_count,
                "first_seen": node.first_seen,
                "last_seen": node.last_seen,
                "properties": node.properties
            },
            "connections": connected_edges
        }


# ============================================================
# SINGLETON
# ============================================================

_engine = None

def get_detection_graph_engine() -> DetectionGraphEngine:
    """Ritorna istanza singleton del Detection Graph Engine"""
    global _engine
    if _engine is None:
        _engine = DetectionGraphEngine()
    return _engine


if __name__ == "__main__":
    # Test
    logging.basicConfig(level=logging.INFO)
    engine = get_detection_graph_engine()
    stats = engine.build_graph(hours=24)
    print(f"✅ Grafo costruito: {stats}")
    print(f"✅ Threats rilevati: {len(engine.threats)}")
    for threat in engine.threats[:5]:
        print(f"   • {threat.pattern_type.value}: {threat.description}")
