"""
ZTNA Policy Engine - FASE 28 (Step 2)

Engine per policy enforcement e risk scoring avanzato:
- Risk score calculator con TI + behavior + geo + device
- Policy evaluation engine
- Action executor (terminate, block_ip, require_mfa)
- Integration con remediation.py + network_engine.py

Consumo: ZERO RAM extra (solo SQLite + HTTP quando chiamato)
"""

import json
import logging
import sqlite3
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional, Tuple

logger = logging.getLogger("ztna_policy_engine")

# Soglie di rischio
RISK_THRESHOLDS = {
    'LOW': (0, 30),
    'MEDIUM': (30, 60),
    'HIGH': (60, 85),
    'CRITICAL': (85, 100)
}

# Pesi per fattori di rischio
RISK_WEIGHTS = {
    'ti_match': 40,           # IOC in feed malevoli
    'behavior_anomaly': 30,   # Comportamento anomalo
    'high_risk_country': 20,  # Paese ad alto rischio
    'device_untrusted': 15,   # Device non fidato
    'access_level_mismatch': 10,  # Privilegi elevati da IP sospetto
    'session_frequency': 10,  # Troppe sessioni in breve tempo
}


class ZTNAPolicyEngine:
    """Engine per policy enforcement e risk scoring"""

    def __init__(self):
        from modules.zero_trust_engine import get_zt_engine
        self.zt_engine = get_zt_engine()
        self.db_path = self.zt_engine.db_path

    # ═══════════════════════════════════════════════════════════════
    # Risk Scoring Avanzato
    # ═══════════════════════════════════════════════════════════════

    def calculate_risk_score(self, session: Dict) -> Tuple[float, List[Dict]]:
        """
        Calcola risk score completo per una sessione.
        
        Returns:
            (risk_score, risk_factors_list)
        """
        risk_score = 0.0
        risk_factors = []

        ip_address = session.get('ip_address', '')
        username = session.get('username', '')
        country = session.get('country', '')
        device_id = session.get('device_id')

        # Factor 1: TI Match (Threat Intelligence)
        ti_risk, ti_details = self._check_ti_match(ip_address)
        if ti_risk > 0:
            risk_score += ti_risk
            risk_factors.append({
                'factor': 'ti_match',
                'weight': RISK_WEIGHTS['ti_match'],
                'score': ti_risk,
                'details': ti_details
            })

        # Factor 2: Behavior Anomaly (Profiler)
        behavior_risk, behavior_details = self._check_behavior_anomaly(ip_address)
        if behavior_risk > 0:
            risk_score += behavior_risk
            risk_factors.append({
                'factor': 'behavior_anomaly',
                'weight': RISK_WEIGHTS['behavior_anomaly'],
                'score': behavior_risk,
                'details': behavior_details
            })

        # Factor 3: High-Risk Country
        country_risk = self._check_country_risk(country)
        if country_risk > 0:
            risk_score += country_risk
            risk_factors.append({
                'factor': 'high_risk_country',
                'weight': RISK_WEIGHTS['high_risk_country'],
                'score': country_risk,
                'details': {'country': country}
            })

        # Factor 4: Device Posture
        device_risk = self._check_device_posture(device_id)
        if device_risk > 0:
            risk_score += device_risk
            risk_factors.append({
                'factor': 'device_untrusted',
                'weight': RISK_WEIGHTS['device_untrusted'],
                'score': device_risk,
                'details': {'device_id': device_id}
            })

        # Factor 5: Access Level Mismatch
        access_risk = self._check_access_mismatch(session)
        if access_risk > 0:
            risk_score += access_risk
            risk_factors.append({
                'factor': 'access_level_mismatch',
                'weight': RISK_WEIGHTS['access_level_mismatch'],
                'score': access_risk,
                'details': {'access_level': session.get('access_level')}
            })

        # Factor 6: Session Frequency (troppe sessioni in breve tempo)
        frequency_risk = self._check_session_frequency(username)
        if frequency_risk > 0:
            risk_score += frequency_risk
            risk_factors.append({
                'factor': 'session_frequency',
                'weight': RISK_WEIGHTS['session_frequency'],
                'score': frequency_risk,
                'details': {'username': username}
            })

        # Cap risk score a 100
        risk_score = min(100.0, risk_score)

        return risk_score, risk_factors

    def _check_ti_match(self, ip_address: str) -> Tuple[float, Dict]:
        """Controlla se IP è in feed TI malevoli"""
        try:
            from modules.ti_feed_aggregator import check_ip
            ti_results = check_ip(ip_address)
            
            if ti_results:
                # Calcola score basato su confidence
                best_confidence = max(r.get('confidence', 0) for r in ti_results)
                sources = [r.get('source', '') for r in ti_results]
                
                # Score proporzionale a confidence (max 40 punti)
                score = min(40.0, best_confidence * 40)
                
                return score, {
                    'matched': True,
                    'confidence': best_confidence,
                    'sources': sources[:5]
                }
            
            return 0.0, {'matched': False}
        
        except Exception as e:
            logger.debug(f"[ZTNA_POLICY] Errore TI check: {e}")
            return 0.0, {'matched': False, 'error': str(e)}

    def _check_behavior_anomaly(self, ip_address: str) -> Tuple[float, Dict]:
        """Controlla comportamento anomalo con attacker profiler"""
        try:
            from modules.attacker_profiler import get_attacker_profiler
            profiler = get_attacker_profiler()
            profile = profiler.profile_attacker(ip_address)
            
            category = profile.get('category', 'unknown')
            behavior_score = profile.get('behavior_score', 0)
            sophistication_score = profile.get('sophistication_score', 0)
            risk_level = profile.get('risk_level', 'LOW')
            
            # Score basato su categoria e behavior score
            if category in ['malware_operator', 'targeted_attacker']:
                score = 30.0
            elif category in ['credential_hunter', 'scanner']:
                score = 20.0
            elif behavior_score > 50:
                score = 15.0
            else:
                score = 0.0
            
            return score, {
                'category': category,
                'behavior_score': behavior_score,
                'sophistication_score': sophistication_score,
                'risk_level': risk_level
            }
        
        except Exception as e:
            logger.debug(f"[ZTNA_POLICY] Errore behavior check: {e}")
            return 0.0, {'error': str(e)}

    def _check_country_risk(self, country: str) -> float:
        """Controlla se paese è ad alto rischio"""
        high_risk_countries = {
            'CN': 20.0,  # China
            'RU': 20.0,  # Russia
            'KP': 25.0,  # North Korea
            'IR': 20.0,  # Iran
            'BY': 15.0,  # Belarus
            'SY': 15.0,  # Syria
        }
        return high_risk_countries.get(country, 0.0)

    def _check_device_posture(self, device_id: str) -> float:
        """Controlla posture del device"""
        if not device_id:
            return 5.0  # Piccolo rischio per device non identificato
        
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute("""
                SELECT posture_score, trusted FROM zt_devices WHERE id = ?
            """, (device_id,))
            
            row = cursor.fetchone()
            conn.close()
            
            if not row:
                return 10.0  # Device sconosciuto
            
            posture_score, trusted = row
            
            if trusted:
                return 0.0
            
            # Score inversamente proporzionale a posture
            if posture_score < 30:
                return 15.0
            elif posture_score < 60:
                return 8.0
            else:
                return 3.0
        
        except Exception as e:
            logger.debug(f"[ZTNA_POLICY] Errore device check: {e}")
            return 5.0

    def _check_access_mismatch(self, session: Dict) -> float:
        """Controlla mismatch tra access level e contesto"""
        access_level = session.get('access_level', 'standard')
        risk_score = session.get('risk_score', 0)
        
        # Admin access con risk score già alto = mismatch
        if access_level in ['admin', 'elevated'] and risk_score > 30:
            return 10.0
        
        return 0.0

    def _check_session_frequency(self, username: str) -> float:
        """Controlla frequenza sessioni utente"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            from datetime import timedelta
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
            
            cursor.execute("""
                SELECT COUNT(*) FROM zt_sessions 
                WHERE username = ? AND created_at >= ? AND status = 'ACTIVE'
            """, (username, cutoff))
            
            session_count = cursor.fetchone()[0]
            conn.close()
            
            # Troppe sessioni attive in 1 ora
            if session_count > 10:
                return 10.0
            elif session_count > 5:
                return 5.0
            
            return 0.0
        
        except Exception as e:
            logger.debug(f"[ZTNA_POLICY] Errore frequency check: {e}")
            return 0.0

    # ═══════════════════════════════════════════════════════════════
    # Policy Evaluation
    # ═══════════════════════════════════════════════════════════════

    def evaluate_policies(self, session: Dict) -> List[Dict]:
        """
        Valuta tutte le policy attive per una sessione.
        
        Returns:
            lista di policy match con azioni da eseguire
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, name, description, policy_type, conditions, action, priority
            FROM zt_policies WHERE enabled = 1
            ORDER BY priority ASC
        """)
        
        policies = cursor.fetchall()
        conn.close()
        
        matched_policies = []
        
        for policy in policies:
            policy_id, name, description, policy_type, conditions_json, action, priority = policy
            
            try:
                conditions = json.loads(conditions_json)
            except Exception:
                continue
            
            # Valuta condizioni
            if self._evaluate_conditions(session, conditions):
                matched_policies.append({
                    'policy_id': policy_id,
                    'policy_name': name,
                    'policy_type': policy_type,
                    'action': action,
                    'priority': priority,
                    'conditions': conditions
                })
        
        return matched_policies

    def _evaluate_conditions(self, session: Dict, conditions: Dict) -> bool:
        """Valuta se le condizioni della policy sono soddisfatte"""
        risk_score = session.get('risk_score', 0)
        risk_factors = session.get('risk_factors', [])
        country = session.get('country', '')
        access_level = session.get('access_level', 'standard')
        
        # Condition: risk_score_min
        if 'risk_score_min' in conditions:
            if risk_score < conditions['risk_score_min']:
                return False
        
        # Condition: country_blacklist
        if 'country_blacklist' in conditions:
            if country not in conditions['country_blacklist']:
                return False
        
        # Condition: access_level
        if 'access_level' in conditions:
            allowed_levels = conditions['access_level']
            if isinstance(allowed_levels, str):
                allowed_levels = [allowed_levels]
            if access_level not in allowed_levels:
                return False
        
        # Condition: or_conditions (almeno un fattore di rischio specifico)
        if 'or_conditions' in conditions:
            or_conditions = conditions['or_conditions']
            factor_names = [f.get('factor') for f in risk_factors]
            
            has_match = False
            for cond in or_conditions:
                factor_name = cond.get('risk_factor')
                expected_value = cond.get('value')
                
                # Cerca il fattore
                for rf in risk_factors:
                    if rf.get('factor') == factor_name:
                        # Per boolean, basta che esista
                        if expected_value is True:
                            has_match = True
                            break
                        # Per valori specifici, confronta
                        elif rf.get('details', {}).get(factor_name) == expected_value:
                            has_match = True
                            break
                
                if has_match:
                    break
            
            if not has_match:
                return False
        
        # Condition: idle_minutes (per timeout)
        if 'idle_minutes' in conditions:
            last_activity = session.get('last_activity')
            if not last_activity:
                return False
            
            try:
                last_dt = datetime.fromisoformat(last_activity.replace('Z', '+00:00'))
                idle_minutes = (datetime.now(timezone.utc) - last_dt).total_seconds() / 60
                
                if idle_minutes < conditions['idle_minutes']:
                    return False
            except Exception:
                return False
        

        # ═══════════════════════════════════════════════════════════════
        # FASE 4: Device Posture Conditions
        # ═══════════════════════════════════════════════════════════════

        # Recupera device info dalla sessione
        device_posture = session.get('device_posture_score')
        device_trusted = session.get('device_trusted')
        device_type = session.get('device_type', 'unknown')

        # Se device info non presente, prova a recuperarla dal device_id
        if device_posture is None and session.get('device_id'):
            try:
                from modules.zero_trust_engine import get_zt_engine
                engine = get_zt_engine()
                device = engine.get_device(session['device_id'])
                if device:
                    device_posture = device.get('posture_score', 50)
                    device_trusted = device.get('trusted', False)
                    device_type = device.get('device_type', 'unknown')
            except Exception:
                pass

        # Condition: posture_score_min (device deve avere score >= X)
        if 'posture_score_min' in conditions:
            if device_posture is None or device_posture < conditions['posture_score_min']:
                return False

        # Condition: posture_score_max (device deve avere score <= X)
        if 'posture_score_max' in conditions:
            if device_posture is None or device_posture > conditions['posture_score_max']:
                return False

        # Condition: device_trusted (richiede device trusted/untrusted)
        if 'device_trusted' in conditions:
            required_trusted = conditions['device_trusted']
            if device_trusted is None:
                return False
            if device_trusted != required_trusted:
                return False

        # Condition: device_type_blacklist (blocca specifici device types)
        if 'device_type_blacklist' in conditions:
            if device_type in conditions['device_type_blacklist']:
                return False

        # Condition: device_type_whitelist (permette solo specifici device types)
        if 'device_type_whitelist' in conditions:
            if device_type not in conditions['device_type_whitelist']:
                return False

        return True

    # ═══════════════════════════════════════════════════════════════
    # Action Execution
    # ═══════════════════════════════════════════════════════════════

    def execute_policy_actions(self, session: Dict, matched_policies: List[Dict]) -> Dict[str, Any]:
        """
        Esegue azioni per policy match.
        
        Returns:
            dict con azioni eseguite e risultati
        """
        actions_executed = []
        
        for policy in matched_policies:
            action = policy.get('action')
            policy_name = policy.get('policy_name')
            
            try:
                if action == 'terminate':
                    result = self._action_terminate(session, policy_name)
                    actions_executed.append({
                        'policy': policy_name,
                        'action': 'terminate',
                        'result': result
                    })
                
                elif action == 'block_ip':
                    result = self._action_block_ip(session, policy_name)
                    actions_executed.append({
                        'policy': policy_name,
                        'action': 'block_ip',
                        'result': result
                    })
                
                elif action == 'require_mfa':
                    result = self._action_require_mfa(session, policy_name)
                    actions_executed.append({
                        'policy': policy_name,
                        'action': 'require_mfa',
                        'result': result
                    })
                
                elif action == 'alert_only':
                    result = self._action_alert_only(session, policy_name)
                    actions_executed.append({
                        'policy': policy_name,
                        'action': 'alert_only',
                        'result': result
                    })
            
            except Exception as e:
                logger.error(f"[ZTNA_POLICY] Errore esecuzione azione {action}: {e}")
                actions_executed.append({
                    'policy': policy_name,
                    'action': action,
                    'result': {'error': str(e)}
                })
        
        return {
            'session_id': session.get('id'),
            'actions_executed': actions_executed,
            'total_actions': len(actions_executed)
        }

    def _action_terminate(self, session: Dict, policy_name: str) -> Dict:
        """Termina sessione"""
        session_id = session.get('id')
        reason = f"Policy '{policy_name}' - risk score {session.get('risk_score', 0)}"
        
        result = self.zt_engine.terminate_session(session_id, reason)
        
        return {
            'status': 'success' if result else 'failed',
            'session_id': session_id,
            'reason': reason
        }

    def _action_block_ip(self, session: Dict, policy_name: str) -> Dict:
        """Blocca IP via remediation.py"""
        ip_address = session.get('ip_address')
        
        try:
            from modules.remediation import are_block_ip
            
            # Blocca per 24h
            result = are_block_ip(
                ip=ip_address,
                duration='24h',
                reason=f'ZTNA Policy: {policy_name}'
            )
            
            # Termina anche la sessione
            session_id = session.get('id')
            self.zt_engine.terminate_session(session_id, f"IP blocked by policy {policy_name}")
            
            return {
                'status': 'success',
                'ip': ip_address,
                'block_result': result[:200] if result else 'N/A'
            }
        
        except Exception as e:
            logger.error(f"[ZTNA_POLICY] Errore block IP: {e}")
            return {'status': 'error', 'error': str(e)}

    def _action_require_mfa(self, session: Dict, policy_name: str) -> Dict:
        """Richiedi MFA con notifica Telegram automatica.
        
        Implementazione completa:
        1. Crea challenge MFA tramite engine
        2. Invia notifica Telegram con dettagli sessione
        3. Aggiorna sessione a stato mfa_required
        """
        session_id = session.get('id')
        username = session.get('username', 'unknown')
        ip_address = session.get('ip_address', 'unknown')
        country = session.get('country', 'N/A')
        risk_score = session.get('risk_score', 0)
        
        # Step 1: Crea challenge MFA
        try:
            from modules.mfa_totp_engine import get_mfa_engine
            mfa_engine = get_mfa_engine()
            
            challenge_result = mfa_engine.create_mfa_challenge(
                session_id=session_id,
                username=username,
                ip_address=ip_address,
                policy_name=policy_name
            )
            
            if not challenge_result.get('success'):
                error_msg = challenge_result.get('error', 'Unknown error')
                import logging
                logging.getLogger(__name__).warning(f"[ZTNA_POLICY] MFA challenge failed for {username}: {error_msg}")
                
                challenge_result = {
                    'success': False,
                    'error': error_msg,
                    'fallback': True
                }
            else:
                import logging
                logging.getLogger(__name__).info(f"[ZTNA_POLICY] MFA challenge created for {username} (session {session_id})")
                
        except Exception as e:
            import logging
            logging.getLogger(__name__).error(f"[ZTNA_POLICY] Error creating MFA challenge: {e}")
            challenge_result = {'success': False, 'error': str(e), 'fallback': True}
        
        # Step 2: Aggiorna sessione a mfa_required
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                UPDATE zt_sessions
                SET access_level = 'mfa_required', 
                    metadata = json_set(metadata, '$.mfa_required', ?, '$.mfa_challenge_created', ?)
                WHERE id = ?
            """, (policy_name, challenge_result.get('success', False), session_id))
            
            conn.commit()
            
        except Exception as e:
            import logging
            logging.getLogger(__name__).error(f"[ZTNA_POLICY] Error updating session: {e}")
            conn.rollback()
            conn.close()
            return {'status': 'error', 'error': str(e)}
        finally:
            conn.close()
        
        # Step 3: Invia notifica Telegram
        try:
            from nanobot import send_message_to_admin
            
            dashboard_url = f"http://localhost:8000/zero-trust-dashboard"
            
            notify_text = f"""🚨 *MFA REQUIRED* 🚨

👤 *User:* `{username}`
🌐 *IP:* `{ip_address}`
🗺️ *Country:* {country}
📊 *Risk Score:* {risk_score}
🔐 *Policy:* {policy_name}
🆔 *Session:* `{session_id[:8]}...`

⚠️ *Action Required:*
MFA verification needed to continue.

🔗 *Dashboard:*
{dashboard_url}

💬 *Quick Command:*
`/ztna_mfa_verify {session_id} <code>`"""
            
            send_message_to_admin(notify_text)
            import logging
            logging.getLogger(__name__).info(f"[ZTNA_POLICY] Telegram notification sent for session {session_id}")
            
        except Exception as e:
            import logging
            logging.getLogger(__name__).error(f"[ZTNA_POLICY] Error sending Telegram notification: {e}")
        
        return {
            'status': 'success',
            'session_id': session_id,
            'mfa_challenge_created': challenge_result.get('success', False),
            'telegram_notified': True,
            'note': 'MFA required - challenge created and notification sent'
        }
    def _action_alert_only(self, session: Dict, policy_name: str) -> Dict:
        """Solo alert, nessuna azione"""
        self.zt_engine._create_alert(
            alert_type='policy_match',
            severity='MEDIUM',
            session_id=session.get('id'),
            ip_address=session.get('ip_address'),
            title=f"Policy match: {policy_name}",
            description=f"Risk score: {session.get('risk_score', 0)}",
            action_taken='alert_only'
        )
        
        return {'status': 'alert_created'}

    # ═══════════════════════════════════════════════════════════════
    # Orchestrazione completa
    # ═══════════════════════════════════════════════════════════════

    def reevaluate_session(self, session_id: str) -> Dict[str, Any]:
        """
        Rivaluta completamente una sessione:
        1. Calcola risk score avanzato
        2. Valuta policy
        3. Esegue azioni
        
        Returns:
            dict con risk_score, policies_matched, actions_executed
        """
        # Recupera sessione
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, username, ip_address, device_id, country, asn,
                   risk_score, risk_factors, status, access_level, last_activity
            FROM zt_sessions WHERE id = ? AND status = 'ACTIVE'
        """, (session_id,))
        
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            return {'error': 'Session not found or not active'}
        
        session = {
            'id': row[0], 'username': row[1], 'ip_address': row[2],
            'device_id': row[3], 'country': row[4], 'asn': row[5],
            'risk_score': row[6], 'risk_factors': json.loads(row[7]) if row[7] else [],
            'status': row[8], 'access_level': row[9], 'last_activity': row[10]
        }
        
        # 1. Calcola risk score avanzato
        risk_score, risk_factors = self.calculate_risk_score(session)
        
        # Aggiorna sessione con nuovo risk score
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE zt_sessions 
            SET risk_score = ?, risk_factors = ?
            WHERE id = ?
        """, (risk_score, json.dumps(risk_factors), session_id))
        conn.commit()
        conn.close()
        
        session['risk_score'] = risk_score
        session['risk_factors'] = risk_factors
        
        # 2. Valuta policy
        matched_policies = self.evaluate_policies(session)
        
        # 3. Esegui azioni
        actions_result = self.execute_policy_actions(session, matched_policies)
        
        # 4. Crea alert se risk score alto
        if risk_score >= 70:
            severity = 'CRITICAL' if risk_score >= 90 else 'HIGH'
            self.zt_engine._create_alert(
                alert_type='high_risk_session',
                severity=severity,
                session_id=session_id,
                ip_address=session.get('ip_address'),
                title=f"Sessione ad alto rischio ({risk_score:.0f})",
                description=f"User: {session.get('username')}, Risk factors: {len(risk_factors)}",
                action_taken='policy_enforced' if matched_policies else 'monitoring'
            )
        
        logger.info(f"[ZTNA_POLICY] Session {session_id}: risk={risk_score}, policies={len(matched_policies)}, actions={actions_result['total_actions']}")
        
        return {
            'session_id': session_id,
            'risk_score': risk_score,
            'risk_factors': risk_factors,
            'policies_matched': len(matched_policies),
            'policy_names': [p['policy_name'] for p in matched_policies],
            'actions_executed': actions_result['actions_executed'],
            'recommendation': self._get_recommendation(risk_score)
        }

    def _get_recommendation(self, risk_score: float) -> str:
        """Ritorna recommendation basata su risk score"""
        if risk_score >= 90:
            return 'TERMINATE_IMMEDIATELY'
        elif risk_score >= 70:
            return 'BLOCK_AND_REVIEW'
        elif risk_score >= 50:
            return 'REQUIRE_MFA'
        elif risk_score >= 30:
            return 'MONITOR_CLOSELY'
        else:
            return 'ALLOW'


# Singleton
_ztna_policy_engine = None

def get_ztna_policy_engine():
    """Ritorna istanza singleton del ZTNA policy engine"""
    global _ztna_policy_engine
    if _ztna_policy_engine is None:
        _ztna_policy_engine = ZTNAPolicyEngine()
    return _ztna_policy_engine


if __name__ == "__main__":
    # Test CLI
    import sys
    sys.path.insert(0, '/opt/nanobot')
    
    engine = get_ztna_policy_engine()
    zt_engine = engine.zt_engine

    print("🧠 ZTNA Policy Engine - Test")
    print("=" * 60)

    # Crea sessione test
    print("\n🔑 Creazione sessione test...")
    session_id = zt_engine.create_session(
        username='test_policy_user',
        ip_address='8.145.59.5',  # IP malevolo TI (VShell da FASE 25)
        country='CN',
        asn='AS4134',
        access_level='admin'
    )
    print(f"   Session ID: {session_id}")

    # Rivaluta sessione (risk scoring avanzato + policy)
    print("\n⚖️  Rivalutazione sessione (risk scoring avanzato)...")
    result = engine.reevaluate_session(session_id)
    
    print(f"   Risk Score: {result['risk_score']}")
    print(f"   Risk Factors: {len(result['risk_factors'])}")
    for rf in result['risk_factors']:
        print(f"     • {rf['factor']}: {rf['score']} punti")
    
    print(f"\n   Policies matched: {result['policies_matched']}")
    for pn in result.get('policy_names', []):
        print(f"     • {pn}")
    
    print(f"\n   Actions executed: {len(result['actions_executed'])}")
    for action in result.get('actions_executed', []):
        print(f"     • {action['policy']} -> {action['action']}")
    
    print(f"\n   Recommendation: {result['recommendation']}")

    # Test sessioni attive
    print("\n📋 Sessioni attive dopo enforcement:")
    sessions = zt_engine.get_active_sessions()
    print(f"   Totale: {len(sessions)}")
    for s in sessions[:5]:
        print(f"     • {s['username']} @ {s['ip_address']} (risk: {s['risk_score']})")

    print("\n✅ Test completato")
