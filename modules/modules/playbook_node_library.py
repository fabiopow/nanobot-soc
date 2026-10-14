"""
Playbook Node Library - FASE 23 (Step 1)

Definisce tutti i nodi disponibili per l'editor visuale drag & drop.
3 categorie: Trigger (inizio), Condition (decisione), Action (esecuzione).

Ogni nodo ha:
- id: identificatore univoco
- type: categoria (trigger/condition/action)
- name: nome visualizzato
- icon: emoji/icona
- color: colore del nodo
- config_schema: schema JSON per configurazione
- yaml_template: template YAML per export
"""

NODE_LIBRARY = {
    # ═══════════════════════════════════════════════════════════
    # TRIGGER (inizio flusso)
    # ═══════════════════════════════════════════════════════════
    "trigger_suricata": {
        "id": "trigger_suricata",
        "type": "trigger",
        "name": "Suricata Alert",
        "icon": "🎯",
        "color": "#ff6b6b",
        "description": "Trigger su alert Suricata",
        "config_schema": {
            "severity": {"type": "select", "options": ["CRITICAL", "HIGH", "MEDIUM", "LOW"], "multiple": True},
            "signature": {"type": "text", "placeholder": "Es: ET TROJAN"},
            "protocol": {"type": "select", "options": ["TCP", "UDP", "HTTP", "TLS", "ANY"]}
        },
        "yaml_template": """  severity: [{severity}]
  signature: "{signature}"
  protocol: "{protocol}"
"""
    },
    
    "trigger_ti_match": {
        "id": "trigger_ti_match",
        "type": "trigger",
        "name": "TI Match",
        "icon": "🧠",
        "color": "#7b61ff",
        "description": "Match con feed Threat Intelligence",
        "config_schema": {
            "source": {"type": "select", "options": ["threatfox", "malwarebazaar", "otx", "urlhaus"], "multiple": True},
            "confidence_min": {"type": "number", "min": 0, "max": 100, "default": 70},
            "tags": {"type": "text", "placeholder": "c2, ransomware, apt (separati da virgola)"}
        },
        "yaml_template": """  ti_source: [{source}]
  ti_confidence_min: {confidence_min}
  ti_tags: [{tags}]
"""
    },
    
    "trigger_geo_anomaly": {
        "id": "trigger_geo_anomaly",
        "type": "trigger",
        "name": "Geo Anomaly",
        "icon": "🌍",
        "color": "#f59e0b",
        "description": "Anomalia geografica rilevata",
        "config_schema": {
            "countries": {"type": "text", "placeholder": "RU, CN, KP (separati da virgola)"},
            "isp_pattern": {"type": "text", "placeholder": "tor, vpn, hosting"}
        },
        "yaml_template": """  geo: [{countries}]
  isp_pattern: "{isp_pattern}"
"""
    },
    
    "trigger_ai_anomaly": {
        "id": "trigger_ai_anomaly",
        "type": "trigger",
        "name": "AI Anomaly",
        "icon": "🧠",
        "color": "#51cf66",
        "description": "Anomaly Score ML elevato",
        "config_schema": {
            "score_min": {"type": "number", "min": 0, "max": 100, "default": 60},
            "level": {"type": "select", "options": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]}
        },
        "yaml_template": """  ai_anomaly_score_min: {score_min}
  ai_anomaly_level: "{level}"
"""
    },
    
    "trigger_mitre": {
        "id": "trigger_mitre",
        "type": "trigger",
        "name": "MITRE Technique",
        "icon": "🎯",
        "color": "#ff6b6b",
        "description": "Tecnica MITRE ATT&CK rilevata",
        "config_schema": {
            "technique": {"type": "text", "placeholder": "T1486, T1490 (separati da virgola)"},
            "severity": {"type": "select", "options": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]}
        },
        "yaml_template": """  mitre_technique: [{technique}]
  severity: [{severity}]
"""
    },
    
    # ═══════════════════════════════════════════════════════════
    # CONDITION (decisione)
    # ═══════════════════════════════════════════════════════════
    "condition_reputation": {
        "id": "condition_reputation",
        "type": "condition",
        "name": "Reputation Check",
        "icon": "⭐",
        "color": "#00d4ff",
        "description": "Verifica reputation IP",
        "config_schema": {
            "min_score": {"type": "number", "min": 0, "max": 100, "default": 80},
            "abuseipdb_min": {"type": "number", "min": 0, "max": 100, "default": 75}
        },
        "yaml_template": """    - condition: reputation_check
      config:
        min_score: {min_score}
        abuseipdb_min: {abuseipdb_min}
"""
    },
    
    "condition_whitelist": {
        "id": "condition_whitelist",
        "type": "condition",
        "name": "Whitelist Check",
        "icon": "✅",
        "color": "#51cf66",
        "description": "Verifica se IP in whitelist",
        "config_schema": {
            "action_if_whitelisted": {"type": "select", "options": ["skip", "stop"], "default": "skip"}
        },
        "yaml_template": """    - condition: whitelist_check
      config:
        action_if_whitelisted: "{action_if_whitelisted}"
"""
    },
    
    "condition_time_window": {
        "id": "condition_time_window",
        "type": "condition",
        "name": "Time Window",
        "icon": "🕐",
        "color": "#f59e0b",
        "description": "Verifica fascia oraria",
        "config_schema": {
            "start_hour": {"type": "number", "min": 0, "max": 23, "default": 0},
            "end_hour": {"type": "number", "min": 0, "max": 23, "default": 23},
            "days": {"type": "select", "options": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], "multiple": True}
        },
        "yaml_template": """    - condition: time_window
      config:
        start_hour: {start_hour}
        end_hour: {end_hour}
        days: [{days}]
"""
    },
    
    # ═══════════════════════════════════════════════════════════
    # ACTION (esecuzione)
    # ═══════════════════════════════════════════════════════════
    "action_auto_ban": {
        "id": "action_auto_ban",
        "type": "action",
        "name": "Auto Ban",
        "icon": "🚫",
        "color": "#ff6b6b",
        "description": "Ban automatico IP",
        "config_schema": {
            "duration": {"type": "select", "options": ["1h", "6h", "24h", "48h", "7d", "permanent"], "default": "24h"},
            "reason": {"type": "text", "placeholder": "Motivo del ban"}
        },
        "yaml_template": """  - type: auto_ban
    config:
      duration: "{duration}"
      reason: "{reason}"
"""
    },
    
    "action_telegram_alert": {
        "id": "action_telegram_alert",
        "type": "action",
        "name": "Telegram Alert",
        "icon": "📱",
        "color": "#00d4ff",
        "description": "Invia alert Telegram",
        "config_schema": {
            "message": {"type": "textarea", "placeholder": "Messaggio con variabili: {ip}, {severity}, {actor}"},
            "silent": {"type": "boolean", "default": False}
        },
        "yaml_template": """  - type: telegram_alert
    config:
      message: |
        {message}
      silent: {silent}
"""
    },
    
    "action_log_event": {
        "id": "action_log_event",
        "type": "action",
        "name": "Log Event",
        "icon": "📝",
        "color": "#7b61ff",
        "description": "Log evento su file",
        "config_schema": {
            "file": {"type": "text", "placeholder": "/opt/nanobot/logs/custom.log"},
            "format": {"type": "select", "options": ["json", "text"], "default": "json"}
        },
        "yaml_template": """  - type: log_event
    config:
      file: "{file}"
      format: "{format}"
"""
    },
    
    "action_enrich_osint": {
        "id": "action_enrich_osint",
        "type": "action",
        "name": "Enrich OSINT",
        "icon": "🔍",
        "color": "#51cf66",
        "description": "Arricchimento OSINT",
        "config_schema": {
            "sources": {"type": "select", "options": ["abuseipdb", "virustotal", "greynoise", "shodan"], "multiple": True}
        },
        "yaml_template": """  - type: enrich_osint
    config:
      sources: [{sources}]
"""
    },
    
    "action_deception_canary": {
        "id": "action_deception_canary",
        "type": "action",
        "name": "Deploy Canary",
        "icon": "🎣",
        "color": "#f59e0b",
        "description": "Deploy canary token",
        "config_schema": {
            "canary_type": {"type": "select", "options": ["dns", "http", "file", "email"]},
            "duration": {"type": "select", "options": ["1h", "24h", "7d", "30d"], "default": "24h"}
        },
        "yaml_template": """  - type: deploy_canary
    config:
      canary_type: "{canary_type}"
      duration: "{duration}"
"""
    },
    
    "action_notify_slack": {
        "id": "action_notify_slack",
        "type": "action",
        "name": "Slack Notify",
        "icon": "💬",
        "color": "#00d4ff",
        "description": "Notifica Slack",
        "config_schema": {
            "channel": {"type": "text", "placeholder": "#security-alerts"},
            "message": {"type": "textarea", "placeholder": "Messaggio con variabili"}
        },
        "yaml_template": """  - type: notify_slack
    config:
      channel: "{channel}"
      message: |
        {message}
"""
    },
    
    "action_isolate_host": {
        "id": "action_isolate_host",
        "type": "action",
        "name": "Isolate Host",
        "icon": "🔒",
        "color": "#ff6b6b",
        "description": "Isola host dalla rete",
        "config_schema": {
            "duration": {"type": "select", "options": ["30m", "1h", "6h", "24h"], "default": "1h"},
            "reason": {"type": "text", "placeholder": "Motivo isolamento"}
        },
        "yaml_template": """  - type: isolate_host
    config:
      duration: "{duration}"
      reason: "{reason}"
"""
    },
    
    "action_sandbox_execute": {
        "id": "action_sandbox_execute",
        "type": "action",
        "name": "Sandbox Execute",
        "icon": "🧪",
        "color": "#7b61ff",
        "description": "Esecuzione in sandbox",
        "config_schema": {
            "timeout": {"type": "number", "min": 10, "max": 300, "default": 60},
            "capture_output": {"type": "boolean", "default": True}
        },
        "yaml_template": """  - type: sandbox_execute
    config:
      timeout: {timeout}
      capture_output: {capture_output}
"""
    },

    # ═══════════════════════════════════════════════════════════
    # FASE 35: ADVANCED BRANCHING (IF/ELSE)
    # ═══════════════════════════════════════════════════════════
    "branch_if_else": {
        "id": "branch_if_else",
        "type": "condition",
        "name": "IF / ELSE Branch",
        "icon": "🔀",
        "description": "Branching condizionale IF/ELSE con operatori",
        "category": "Advanced",
        "phase35": True,
        "config": {
            "operator": {"type": "select", "options": ["eq", "ne", "gt", "lt", "gte", "lte", "contains", "startswith", "endswith", "regex", "exists", "not_exists"], "default": "eq"},
            "left": {"type": "text", "placeholder": "{{ variable }}"},
            "right": {"type": "text", "placeholder": "valore o {{ var }}"}
        },
        "outputs": ["then", "else"]
    },

    # ═══════════════════════════════════════════════════════════
    # FASE 35: LOOPS (FOR / WHILE)
    # ═══════════════════════════════════════════════════════════
    "loop_for": {
        "id": "loop_for",
        "type": "loop",
        "name": "FOR Loop",
        "icon": "🔄",
        "description": "Loop FOR su lista variabili",
        "category": "Advanced",
        "phase35": True,
        "config": {
            "variable": {"type": "text", "default": "item"},
            "in": {"type": "text", "placeholder": "{{ list_var }}"},
            "max_iterations": {"type": "number", "default": 100}
        },
        "outputs": ["do"]
    },
    "loop_while": {
        "id": "loop_while",
        "type": "loop",
        "name": "WHILE Loop",
        "icon": "🔁",
        "description": "Loop WHILE con condizione",
        "category": "Advanced",
        "phase35": True,
        "config": {
            "operator": {"type": "select", "options": ["eq", "ne", "gt", "lt", "gte", "lte"], "default": "lt"},
            "left": {"type": "text", "placeholder": "{{ counter }}"},
            "right": {"type": "text", "placeholder": "10"},
            "max_iterations": {"type": "number", "default": 100}
        },
        "outputs": ["do"]
    },

    # ═══════════════════════════════════════════════════════════
    # FASE 35: VARIABILI
    # ═══════════════════════════════════════════════════════════
    "set_variable": {
        "id": "set_variable",
        "type": "action",
        "name": "Set Variable",
        "icon": "📦",
        "description": "Imposta variabile nel contesto",
        "category": "Advanced",
        "phase35": True,
        "config": {
            "name": {"type": "text", "placeholder": "nome_variabile"},
            "value": {"type": "text", "placeholder": "{{ template }}"}
        }
    },
    "render_template": {
        "id": "render_template",
        "type": "action",
        "name": "Render Template",
        "icon": "📝",
        "description": "Render Jinja2 template con variabili",
        "category": "Advanced",
        "phase35": True,
        "config": {
            "template": {"type": "textarea", "placeholder": "Alert su {{ ip }}"}
        }
    },

    # ═══════════════════════════════════════════════════════════
    # FASE 35: APPROVAL WORKFLOW
    # ═══════════════════════════════════════════════════════════
    "approval_request": {
        "id": "approval_request",
        "type": "action",
        "name": "Request Approval",
        "icon": "👥",
        "description": "Richiedi approvazione umana (multi-level)",
        "category": "Advanced",
        "phase35": True,
        "config": {
            "approvers": {"type": "text", "placeholder": "soc_lead,admin"},
            "timeout": {"type": "number", "default": 3600, "unit": "seconds"},
            "description": {"type": "text", "placeholder": "Approvazione richiesta per..."}
        }
    },

    # ═══════════════════════════════════════════════════════════
    # FASE 35: RT COMMANDS INTEGRATION
    # ═══════════════════════════════════════════════════════════
    "rt_command": {
        "id": "rt_command",
        "type": "action",
        "name": "RT Command",
        "icon": "🎯",
        "description": "Esegui comando Red Team (/rt list, start, status)",
        "category": "Advanced",
        "phase35": True,
        "config": {
            "subcommand": {"type": "select", "options": ["list", "start", "status", "templates", "history", "report"], "default": "list"},
            "args": {"type": "text", "placeholder": "template o ID"}
        }
    },

    # ═══════════════════════════════════════════════════════════
    # FASE 35: CALL PLAYBOOK (RICORSIONE)
    # ═══════════════════════════════════════════════════════════
    "ai_decision": {
        "id": "ai_decision",
        "type": "action",
        "name": "AI Decision",
        "icon": "🤖",
        "description": "Decisione autonoma AI con explainability e confidence scoring",
        "category": "Advanced",
        "phase35": True,
        "phase36": True,
        "config": {
            "target": {"type": "text", "placeholder": "{{ event.src_ip }}"},
            "target_type": {"type": "select", "options": ["ip", "domain", "email"], "default": "ip"},
            "confidence_threshold": {"type": "number", "default": 0.7, "min": 0.1, "max": 1.0},
            "auto_execute_high": {"type": "boolean", "default": True, "label": "Auto-esegui se confidence > 0.85"}
        }
    },
    "call_playbook": {
        "id": "call_playbook",
        "type": "action",
        "name": "Call Playbook",
        "icon": "📞",
        "description": "Chiama un altro playbook (ricorsione controllata)",
        "category": "Advanced",
        "phase35": True,
        "config": {
            "playbook_id": {"type": "text", "placeholder": "id_playbook"},
            "context": {"type": "json", "placeholder": "{}"}
        }
    },
}


def get_node_library():
    """Ritorna libreria nodi completa"""
    return NODE_LIBRARY


def get_nodes_by_type(node_type: str):
    """Ritorna nodi filtrati per tipo"""
    return {k: v for k, v in NODE_LIBRARY.items() if v['type'] == node_type}


def get_node(node_id: str):
    """Ritorna singolo nodo"""
    return NODE_LIBRARY.get(node_id)


def get_library_stats():
    """Statistiche libreria"""
    triggers = len([n for n in NODE_LIBRARY.values() if n['type'] == 'trigger'])
    conditions = len([n for n in NODE_LIBRARY.values() if n['type'] == 'condition'])
    actions = len([n for n in NODE_LIBRARY.values() if n['type'] == 'action'])
    
    return {
        'total': len(NODE_LIBRARY),
        'triggers': triggers,
        'conditions': conditions,
        'actions': actions
    }


if __name__ == "__main__":
    import json
    print("📚 Playbook Node Library")
    print(json.dumps(get_library_stats(), indent=2))
    print("\n🎯 Trigger:")
    for node_id, node in get_nodes_by_type('trigger').items():
        print(f"  • {node['icon']} {node['name']}")
    print("\n🔀 Condition:")
    for node_id, node in get_nodes_by_type('condition').items():
        print(f"  • {node['icon']} {node['name']}")
    print("\n⚡ Action:")
    for node_id, node in get_nodes_by_type('action').items():
        print(f"  • {node['icon']} {node['name']}")
