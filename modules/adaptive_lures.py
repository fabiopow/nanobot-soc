"""
Adaptive Lure System - FASE 24 (Step 5)

Sistema che suggerisce e genera automaticamente esche (lures)
basandosi sul profilo comportamentale dell'attaccante.

Logica:
1. Analizza profilo attaccante (da AttackerProfiler)
2. Seleziona tipo esca più efficace per categoria
3. Genera esca con TTL appropriato
4. Logga deployment per tracking

Categorie lure:
- scanner → honeypot_multiport (molte porte aperte)
- credential_hunter → fake_login_page (login bait)
- malware_operator → canary_aws_credentials (credenziali fake)
- targeted_attacker → canary_kubeconfig (config sensibili)
- bot → generic_honeyport (porta semplice)
"""

import logging
from typing import Dict, Optional, Any
from modules.attacker_profiler import get_attacker_profiler
from modules.canary_tokens import get_canary_engine

logger = logging.getLogger("adaptive_lures")


class AdaptiveLureSystem:
    """Sistema che adatta le esche al profilo dell'attaccante"""

    # Configurazione lure per categoria
    LURE_CONFIG = {
        "scanner": {
            "generator": "honeyport",
            "ports": [8080, 8443, 9090, 3128, 1080],
            "ttl_hours": 72,
            "description": "Multi-port honeypot per scanner"
        },
        "credential_hunter": {
            "generator": "aws",
            "ttl_hours": 24,
            "one_shot": 1,
            "auto_rotate": 1,
            "description": "AWS credentials bait per credential hunter"
        },
        "malware_operator": {
            "generator": "kubeconfig",
            "ttl_hours": 48,
            "description": "Kubernetes config per malware operator (C2)"
        },
        "targeted_attacker": {
            "generator": "vault",
            "ttl_hours": 12,
            "one_shot": 1,
            "description": "Vault token per targeted attacker (alta sicurezza)"
        },
        "bot": {
            "generator": "jwt",
            "ttl_hours": 6,
            "description": "JWT token per bot (scadenza rapida)"
        },
        "unknown": {
            "generator": "aws",
            "ttl_hours": 48,
            "description": "AWS credentials generico per unknown"
        }
    }

    def __init__(self):
        self.profiler = get_attacker_profiler()
        self.engine = get_canary_engine()

    def recommend_lure(self, ip: str) -> Dict[str, Any]:
        """
        Raccomanda esca migliore per un IP basandosi sul profilo.

        Returns:
            dict con lure_type, config, expected_effectiveness
        """
        profile = self.profiler.profile_attacker(ip)
        category = profile["category"]
        sophistication = profile["sophistication_score"]

        # Ottieni configurazione lure per categoria
        lure_config = self.LURE_CONFIG.get(category, self.LURE_CONFIG["unknown"])

        # Se attacker sofisticato, aumenta TTL e complessità
        if sophistication > 70:
            lure_config["ttl_hours"] = int(lure_config["ttl_hours"] * 1.5)
            lure_config["description"] += " (enhanced per sofisticazione alta)"

        # Calcola expected_effectiveness (0-100)
        effectiveness = self._calculate_effectiveness(category, sophistication, profile)

        return {
            "ip": ip,
            "attacker_category": category,
            "attacker_sophistication": sophistication,
            "lure_type": lure_config["generator"],
            "lure_config": {
                "ttl_hours": lure_config.get("ttl_hours", 24),
                "one_shot": lure_config.get("one_shot", 0),
                "auto_rotate": lure_config.get("auto_rotate", 0)
            },
            "expected_effectiveness": effectiveness,
            "description": lure_config["description"],
            "recommended_action": "deploy" if effectiveness > 50 else "monitor"
        }

    def deploy_adaptive_lure(self, ip: str, auto_deploy: bool = False) -> Dict[str, Any]:
        """
        Genera e deploya esca adattiva per un IP.

        Args:
            ip: IP dell'attaccante
            auto_deploy: se True, genera automaticamente l'esca

        Returns:
            dict con lure details + deployment status
        """
        recommendation = self.recommend_lure(ip)

        if not auto_deploy:
            return {
                "status": "recommendation_only",
                "recommendation": recommendation,
                "message": "Set auto_deploy=True per generare esca automaticamente"
            }

        # Genera esca basata su raccomandazione
        lure_type = recommendation["lure_type"]
        lure_config = recommendation["lure_config"]

        try:
            generator_method = getattr(self.engine, f"generate_{lure_type}", None)
            if not generator_method:
                # Fallback a AWS se metodo non esiste
                generator_method = self.engine.generate_aws_credentials
                lure_type = "aws"

            # Genera token con parametri adattivi
            metadata = {
                "deployed_for_ip": ip,
                "attacker_category": recommendation["attacker_category"],
                "attacker_sophistication": recommendation["attacker_sophistication"],
                "adaptive": True
            }

            token = generator_method(
                metadata=metadata,
                ttl_hours=lure_config["ttl_hours"],
                one_shot=lure_config.get("one_shot", 0),
                auto_rotate=lure_config.get("auto_rotate", 0)
            )

            logger.info(f"[ADAPTIVE-LURE] Deployed {lure_type} for {ip}: {token['id']}")

            return {
                "status": "deployed",
                "token_id": token["id"],
                "token_type": lure_type,
                "recommendation": recommendation,
                "token_details": token
            }

        except Exception as e:
            logger.error(f"[ADAPTIVE-LURE] Errore deploy per {ip}: {e}")
            return {
                "status": "error",
                "error": str(e),
                "recommendation": recommendation
            }

    def suggest_lures_for_top_attackers(self, limit: int = 10) -> Dict[str, Any]:
        """
        Suggerisce esche per i top attackers per risk level.

        Returns:
            dict con lista suggerimenti
        """
        profiles = self.profiler.get_all_profiles(limit=100)

        # Filtra solo HIGH e CRITICAL
        high_risk = [p for p in profiles if p["risk_level"] in ["HIGH", "CRITICAL"]]

        suggestions = []
        for profile in high_risk[:limit]:
            ip = profile["ip"]
            recommendation = self.recommend_lure(ip)

            suggestions.append({
                "ip": ip,
                "risk_level": profile["risk_level"],
                "behavior_score": profile["behavior_score"],
                "recommendation": recommendation
            })

        return {
            "total_suggestions": len(suggestions),
            "suggestions": suggestions
        }

    def _calculate_effectiveness(self, category: str, sophistication: int, profile: Dict) -> int:
        """
        Calcola efficacia attesa dell'esca (0-100).

        Basato su:
        - Match categoria-lure
        - Sophistication score
        - Behavior score
        """
        # Base effectiveness per match categoria
        base_effectiveness = {
            "scanner": 80,
            "credential_hunter": 90,
            "malware_operator": 75,
            "targeted_attacker": 85,
            "bot": 60,
            "unknown": 40
        }.get(category, 50)

        # Aggiustamento per sophistication
        if sophistication > 70:
            # Attaccanti sofisticati riconoscono esche semplici
            base_effectiveness -= 20
        elif sophistication > 40:
            base_effectiveness -= 10

        # Bonus per behavior score alto (attaccante attivo)
        behavior = profile.get("behavior_score", 0)
        if behavior > 70:
            base_effectiveness += 10
        elif behavior < 30:
            base_effectiveness -= 10

        return max(0, min(100, base_effectiveness))

    def get_lure_stats(self) -> Dict[str, Any]:
        """Statistiche sulle esche deployate adattivamente"""
        import sqlite3

        conn = sqlite3.connect(self.engine.db_path)
        cursor = conn.cursor()

        # Conta token adattivi
        cursor.execute("""
            SELECT COUNT(*) FROM canary_tokens
            WHERE metadata LIKE '%"adaptive": true%'
        """)
        adaptive_count = cursor.fetchone()[0]

        # Conta token adattivi triggerati
        cursor.execute("""
            SELECT COUNT(DISTINCT t.id) FROM canary_tokens t
            JOIN canary_hits h ON t.id = h.token_id
            WHERE t.metadata LIKE '%"adaptive": true%'
        """)
        triggered_count = cursor.fetchone()[0]

        # Tasso di successo
        success_rate = (triggered_count / adaptive_count * 100) if adaptive_count > 0 else 0

        conn.close()

        return {
            "adaptive_lures_deployed": adaptive_count,
            "adaptive_lures_triggered": triggered_count,
            "success_rate": round(success_rate, 2),
            "lure_categories": self._count_lure_categories()
        }

    def _count_lure_categories(self) -> Dict[str, int]:
        """Conta esche per categoria attaccante"""
        import sqlite3
        import json

        conn = sqlite3.connect(self.engine.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT metadata FROM canary_tokens
            WHERE metadata LIKE '%"adaptive": true%'
        """)

        categories = {}
        for row in cursor.fetchall():
            try:
                metadata = json.loads(row[0])
                cat = metadata.get("attacker_category", "unknown")
                categories[cat] = categories.get(cat, 0) + 1
            except:
                pass

        conn.close()
        return categories


# Singleton
_adaptive_lures = None

def get_adaptive_lures():
    """Ritorna istanza singleton del sistema lure adattivo"""
    global _adaptive_lures
    if _adaptive_lures is None:
        _adaptive_lures = AdaptiveLureSystem()
    return _adaptive_lures


if __name__ == "__main__":
    # Test CLI
    system = get_adaptive_lures()

    print("🎯 Adaptive Lure System - Test")
    print("=" * 60)

    # Test per IP noti
    test_ips = ["127.0.0.1", "8.145.59.5", "177.54.144.8"]

    for ip in test_ips:
        rec = system.recommend_lure(ip)
        print(f"\n🎯 IP: {ip}")
        print(f"   Categoria: {rec['attacker_category']}")
        print(f"   Lure suggerita: {rec['lure_type']}")
        print(f"   TTL: {rec['lure_config']['ttl_hours']}h")
        print(f"   Efficacia attesa: {rec['expected_effectiveness']}%")
        print(f"   Azione: {rec['recommended_action']}")

    # Test deploy automatico (solo per test, non realmente deployato)
    print("\n" + "=" * 60)
    print("🚀 Test deploy automatico:")
    result = system.deploy_adaptive_lure("127.0.0.1", auto_deploy=False)
    print(f"   Status: {result['status']}")
    print(f"   Recommendation: {result['recommendation']['lure_type']}")

    # Statistiche
    print("\n" + "=" * 60)
    print("📊 Statistiche lure:")
    stats = system.get_lure_stats()
    print(f"   Deployed: {stats['adaptive_lures_deployed']}")
    print(f"   Triggered: {stats['adaptive_lures_triggered']}")
    print(f"   Success rate: {stats['success_rate']}%")
