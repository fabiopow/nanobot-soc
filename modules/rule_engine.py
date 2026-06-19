import re

class RuleEngine:
    def __init__(self, alerting_config):
        self.config = alerting_config
        self.rules = alerting_config.get_rules()

    def match_contains(self, event, field, value):
        """Match semplice: il campo contiene una stringa."""
        parts = field.split(".")
        data = event
        for p in parts:
            if p not in data:
                return False
            data = data[p]
        return value.lower() in str(data).lower()

    def match_contains_any(self, event, field, values):
        """Match: il campo contiene una delle stringhe."""
        for v in values:
            if self.match_contains(event, field, v):
                return True
        return False

    def match_source(self, event, source):
        """Match sulla sorgente dell'evento."""
        return event.get("source") == source

    def apply_rules(self, event):
        """
        Applica tutte le regole YAML all'evento.
        Restituisce:
        - category
        - severity
        - rule_name
        """
        for rule in self.rules:
            match = rule.get("match", {})

            # 1) Match sulla sorgente
            if "source" in match:
                if not self.match_source(event, match["source"]):
                    continue

            # 2) Match "contains"
            if "contains" in match:
                field = match["contains"]["field"]
                value = match["contains"]["value"]
                if not self.match_contains(event, field, value):
                    continue

            # 3) Match "contains_any"
            if "contains_any" in match:
                field = match["contains_any"]["field"]
                values = match["contains_any"]["values"]
                if not self.match_contains_any(event, field, values):
                    continue

            # Se siamo qui → la regola è matchata
            category = rule.get("category")
            override_sev = rule.get("override_severity")

            # Severità: override → YAML default
            if override_sev:
                severity = override_sev
            else:
                severity = self.config.get_severity(category)

            return {
                "matched": True,
                "rule_name": rule["name"],
                "category": category,
                "severity": severity,
            }

        # Nessuna regola matchata
        return {
            "matched": False,
            "rule_name": None,
            "category": None,
            "severity": None,
        }

