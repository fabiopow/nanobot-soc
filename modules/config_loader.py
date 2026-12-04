import yaml
import os

class AlertingConfig:
    def __init__(self, path="/opt/nanobot/alerting.yaml"):
        self.path = path
        self.data = self.load_config()

    def load_config(self):
        if not os.path.exists(self.path):
            raise FileNotFoundError(f"alerting.yaml non trovato in {self.path}")

        with open(self.path, "r") as f:
            try:
                return yaml.safe_load(f)
            except yaml.YAMLError as e:
                raise Exception(f"Errore nel parsing di alerting.yaml: {e}")

    def get_category(self, name):
        return self.data.get("categories", {}).get(name, {})

    def get_severity(self, category):
        return self.data.get("severity", {}).get(category, "medium")

    def get_rate_limit(self, severity):
        return self.data.get("rate_limit", {}).get(severity, 300)

    def get_thresholds(self, category):
        return self.data.get("thresholds", {}).get(category, {})

    def get_rules(self):
        return self.data.get("rules", [])

    def get_correlations(self):
        return self.data.get("correlations", [])

    def get_templates(self):
        return self.data.get("format", {}).get("templates", {})
