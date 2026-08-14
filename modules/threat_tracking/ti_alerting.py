"""
Threat Intelligence Alerting - Fase 6f
Alert specifici per Threat Intelligence hits.

Tipi di alert:
- TI Feed Hit: attore correlato a feed MISP/OTX/AbuseIPDB
- JA3 Known: fingerprint JA3 noto in feed TI
- ASN Bulletproof: ASN malevolo rilevato
- Campaign TI Link: campagna collegata a feed TI
- C2 Infrastructure: infrastruttura C2 rilevata
"""
import logging
from datetime import datetime
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


def alert_ti_feed_hit(actor_id: str, feed_name: str, ip: str, 
                      confidence: str = "HIGH", details: str = "") -> bool:
    """
    Alert quando un threat actor è correlato a un feed TI.
    
    Args:
        actor_id: ID dell'attore
        feed_name: nome del feed (MISP, OTX, AbuseIPDB, ecc.)
        ip: IP che ha triggerato l'alert
        confidence: HIGH/MEDIUM/LOW
        details: dettagli aggiuntivi
    
    Returns:
        True se alert inviato
    """
    try:
        from .threat_tracking_alerts import _send, _load_config, _load_sent_alerts, _save_sent_alerts, _is_recently_alerted, _mark_alerted
        
        config = _load_config()
        if not config.get("enabled", False):
            return False
        if not config.get("ti_feed_hits", True):
            return False
        
        sent = _load_sent_alerts()
        cooldown_hours = config.get("ti_alert_cooldown_hours", 12)
        
        # Evita spam: stesso attore + stesso feed entro cooldown
        alert_key = f"{actor_id}_{feed_name}"
        if _is_recently_alerted(sent, "ti_hits", alert_key, hours=cooldown_hours):
            return False
        
        # Costruisci messaggio
        msg = (
            f"⚠️ <b>Threat Actor correlato a feed TI</b>\n\n"
            f"🎯 <b>Actor ID:</b> <code>{actor_id}</code>\n"
            f"📡 <b>Feed:</b> {feed_name}\n"
            f"🌐 <b>IP:</b> <code>{ip}</code>\n"
            f"🎚️ <b>Confidence:</b> {confidence}\n"
            f"⏱️ <b>Rilevato:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}\n"
        )
        
        if details:
            msg += f"📝 <b>Dettagli:</b> {details}\n"
        
        msg += (
            f"\n🚨 <i>Attore presente in threat intelligence feed!</i>\n\n"
            f"📊 <i>/auto_investigate track actor {actor_id}</i>"
        )
        
        success = _send(msg, silent=False)
        
        if success:
            _mark_alerted(sent, "ti_hits", alert_key)
            _save_sent_alerts(sent)
            logger.info(f"[TI-Alert] Feed hit alert: {actor_id} → {feed_name}")
        
        return success
        
    except Exception as e:
        logger.error(f"[TI-Alert] Error sending feed hit alert: {e}", exc_info=True)
        return False


def alert_ja3_known(actor_id: str, ja3_hash: str, feed_name: str, 
                    family: str = "", confidence: str = "HIGH") -> bool:
    """
    Alert quando un JA3 fingerprint è noto in un feed TI.
    
    Args:
        actor_id: ID dell'attore
        ja3_hash: hash JA3
        feed_name: feed dove è stato trovato
        family: famiglia malware (se nota)
        confidence: HIGH/MEDIUM/LOW
    
    Returns:
        True se alert inviato
    """
    try:
        from .threat_tracking_alerts import _send, _load_config, _load_sent_alerts, _save_sent_alerts, _is_recently_alerted, _mark_alerted
        
        config = _load_config()
        if not config.get("enabled", False):
            return False
        if not config.get("ja3_ti_hits", True):
            return False
        
        sent = _load_sent_alerts()
        cooldown_hours = config.get("ti_alert_cooldown_hours", 12)
        
        alert_key = f"{actor_id}_{ja3_hash}"
        if _is_recently_alerted(sent, "ja3_hits", alert_key, hours=cooldown_hours):
            return False
        
        msg = (
            f"🔥 <b>JA3 Fingerprint noto in feed TI</b>\n\n"
            f"🎯 <b>Actor ID:</b> <code>{actor_id}</code>\n"
            f"🔐 <b>JA3:</b> <code>{ja3_hash[:32]}...</code>\n"
            f"📡 <b>Feed:</b> {feed_name}\n"
            f"🎚️ <b>Confidence:</b> {confidence}\n"
            f"⏱️ <b>Rilevato:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}\n"
        )
        
        if family:
            msg += f"🏷️ <b>Malware Family:</b> {family}\n"
        
        msg += (
            f"\n🚨 <i>Fingerprint TLS associato a malware noto!</i>\n\n"
            f"📊 <i>/auto_investigate track actor {actor_id}</i>"
        )
        
        success = _send(msg, silent=False)
        
        if success:
            _mark_alerted(sent, "ja3_hits", alert_key)
            _save_sent_alerts(sent)
            logger.info(f"[TI-Alert] JA3 hit alert: {actor_id} → {ja3_hash[:16]}")
        
        return success
        
    except Exception as e:
        logger.error(f"[TI-Alert] Error sending JA3 alert: {e}", exc_info=True)
        return False


def alert_bulletproof_asn(actor_id: str, asn: str, provider: str, 
                          country: str, confidence: str = "HIGH") -> bool:
    """
    Alert quando un attore usa un ASN bulletproof/malevolo.
    
    Args:
        actor_id: ID dell'attore
        asn: ASN rilevato
        provider: nome provider
        country: paese
        confidence: HIGH/MEDIUM/LOW
    
    Returns:
        True se alert inviato
    """
    try:
        from .threat_tracking_alerts import _send, _load_config, _load_sent_alerts, _save_sent_alerts, _is_recently_alerted, _mark_alerted
        
        config = _load_config()
        if not config.get("enabled", False):
            return False
        if not config.get("bulletproof_asn", True):
            return False
        
        sent = _load_sent_alerts()
        cooldown_hours = config.get("ti_alert_cooldown_hours", 12)
        
        alert_key = f"{actor_id}_{asn}"
        if _is_recently_alerted(sent, "bulletproof_asn", alert_key, hours=cooldown_hours):
            return False
        
        msg = (
            f"🚨 <b>ASN Bulletproof Rilevato</b>\n\n"
            f"🎯 <b>Actor ID:</b> <code>{actor_id}</code>\n"
            f"🏢 <b>ASN:</b> {asn}\n"
            f"☁️ <b>Provider:</b> {provider}\n"
            f"🌍 <b>Country:</b> {country}\n"
            f"🎚️ <b>Confidence:</b> {confidence}\n"
            f"⏱️ <b>Rilevato:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}\n\n"
            f"🚨 <i>Attore utilizza infrastruttura ASN bulletproof!</i>\n\n"
            f"📊 <i>/auto_investigate track actor {actor_id}</i>"
        )
        
        success = _send(msg, silent=False)
        
        if success:
            _mark_alerted(sent, "bulletproof_asn", alert_key)
            _save_sent_alerts(sent)
            logger.info(f"[TI-Alert] Bulletproof ASN alert: {actor_id} → {asn}")
        
        return success
        
    except Exception as e:
        logger.error(f"[TI-Alert] Error sending ASN alert: {e}", exc_info=True)
        return False


def alert_campaign_ti_link(campaign_id: str, feed_name: str, 
                           campaign_name: str, risk_score: float) -> bool:
    """
    Alert quando una campagna è collegata a un feed TI.
    
    Args:
        campaign_id: ID campagna
        feed_name: feed TI
        campaign_name: nome campagna
        risk_score: risk score
    
    Returns:
        True se alert inviato
    """
    try:
        from .threat_tracking_alerts import _send, _load_config, _load_sent_alerts, _save_sent_alerts, _is_recently_alerted, _mark_alerted
        
        config = _load_config()
        if not config.get("enabled", False):
            return False
        if not config.get("campaign_ti_links", True):
            return False
        
        sent = _load_sent_alerts()
        cooldown_hours = config.get("ti_alert_cooldown_hours", 12)
        
        alert_key = f"{campaign_id}_{feed_name}"
        if _is_recently_alerted(sent, "campaign_ti_links", alert_key, hours=cooldown_hours):
            return False
        
        msg = (
            f"🏴‍☠️ <b>Campagna collegata a feed TI</b>\n\n"
            f"🆔 <b>Campaign ID:</b> <code>{campaign_id}</code>\n"
            f"📛 <b>Nome:</b> {campaign_name}\n"
            f"📡 <b>Feed:</b> {feed_name}\n"
            f"🔥 <b>Risk Score:</b> {risk_score:.1f}\n"
            f"⏱️ <b>Rilevato:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}\n\n"
            f"🚨 <i>Campagna presente in threat intelligence feed!</i>\n\n"
            f"📊 <i>Vedi: http://localhost:8000/auto-investigate/campaign-intelligence</i>"
        )
        
        success = _send(msg, silent=(risk_score < 80))
        
        if success:
            _mark_alerted(sent, "campaign_ti_links", alert_key)
            _save_sent_alerts(sent)
            logger.info(f"[TI-Alert] Campaign TI link alert: {campaign_id} → {feed_name}")
        
        return success
        
    except Exception as e:
        logger.error(f"[TI-Alert] Error sending campaign TI alert: {e}", exc_info=True)
        return False


def alert_c2_infrastructure(actor_id: str, ip: str, asn: str, 
                           confidence: str = "HIGH", details: str = "") -> bool:
    """
    Alert quando viene rilevata infrastruttura C2/RAT.
    
    Args:
        actor_id: ID attore
        ip: IP C2
        asn: ASN
        confidence: HIGH/MEDIUM/LOW
        details: dettagli aggiuntivi
    
    Returns:
        True se alert inviato
    """
    try:
        from .threat_tracking_alerts import _send, _load_config, _load_sent_alerts, _save_sent_alerts, _is_recently_alerted, _mark_alerted
        
        config = _load_config()
        if not config.get("enabled", False):
            return False
        if not config.get("c2_infrastructure", True):
            return False
        
        sent = _load_sent_alerts()
        cooldown_hours = config.get("ti_alert_cooldown_hours", 12)
        
        alert_key = f"{actor_id}_c2_{ip}"
        if _is_recently_alerted(sent, "c2_infrastructure", alert_key, hours=cooldown_hours):
            return False
        
        msg = (
            f"📡 <b>C2 Infrastructure Detected</b>\n\n"
            f"🎯 <b>Actor ID:</b> <code>{actor_id}</code>\n"
            f"🌐 <b>C2 IP:</b> <code>{ip}</code>\n"
            f"🏢 <b>ASN:</b> {asn}\n"
            f"🎚️ <b>Confidence:</b> {confidence}\n"
            f"⏱️ <b>Rilevato:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}\n"
        )
        
        if details:
            msg += f"📝 <b>Dettagli:</b> {details}\n"
        
        msg += (
            f"\n🚨 <i>Infrastruttura Command & Control rilevata!</i>\n\n"
            f"📊 <i>/auto_investigate track actor {actor_id}</i>"
        )
        
        success = _send(msg, silent=False)
        
        if success:
            _mark_alerted(sent, "c2_infrastructure", alert_key)
            _save_sent_alerts(sent)
            logger.info(f"[TI-Alert] C2 infrastructure alert: {actor_id} → {ip}")
        
        return success
        
    except Exception as e:
        logger.error(f"[TI-Alert] Error sending C2 alert: {e}", exc_info=True)
        return False


def check_and_send_ti_alerts_for_actor(actor_id: str) -> Dict:
    """
    Controlla e invia tutti gli alert TI per un attore.
    
    Args:
        actor_id: ID dell'attore
    
    Returns:
        Dict con alert inviati
    """
    alerts_sent = {
        "ti_feed_hits": 0,
        "ja3_hits": 0,
        "bulletproof_asn": 0,
        "c2_infrastructure": 0
    }
    
    try:
        from .reputation_scorer import calculate_reputation_score
        from .ti_lookup import lookup_ip, lookup_ja3, lookup_asn
        import sqlite3
        
        # Recupera dati attore
        conn = sqlite3.connect("/opt/nanobot/data/threat_tracking.db")
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        cur.execute("SELECT * FROM threat_actors WHERE actor_id = ?", (actor_id,))
        actor = cur.fetchone()
        
        if not actor:
            conn.close()
            return alerts_sent
        
        # 1. Check TI feed hits (da reputation breakdown)
        reputation = calculate_reputation_score(actor_id)
        if "breakdown" in reputation and "ti_feeds" in reputation["breakdown"]:
            ti_data = reputation["breakdown"]["ti_feeds"]
            if ti_data.get("score", 0) > 0 and "hits" in ti_data:
                for hit in ti_data["hits"]:
                    if alert_ti_feed_hit(
                        actor_id,
                        hit.get("feed"),
                        hit.get("ip"),
                        hit.get("confidence", "MEDIUM")
                    ):
                        alerts_sent["ti_feed_hits"] += 1
        
        # 2. Check JA3 fingerprints
        cur.execute("""
            SELECT DISTINCT ja3_fingerprints FROM attack_sessions
            WHERE actor_id = ? AND ja3_fingerprints IS NOT NULL
        """, (actor_id,))
        
        for row in cur.fetchall():
            try:
                import json
                ja3_list = json.loads(row["ja3_fingerprints"]) if row["ja3_fingerprints"] else []
                for ja3_hash in ja3_list:
                    ja3_data = lookup_ja3(ja3_hash)
                    if ja3_data.get("hits"):
                        for hit in ja3_data["hits"]:
                            if alert_ja3_known(
                                actor_id,
                                ja3_hash,
                                hit.get("feed"),
                                hit.get("family", ""),
                                hit.get("confidence", "MEDIUM")
                            ):
                                alerts_sent["ja3_hits"] += 1
            except:
                pass
        
        # 3. Check ASN reputation
        cur.execute("""
            SELECT DISTINCT source_asn, source_provider, source_country
            FROM attack_sessions
            WHERE actor_id = ? AND source_asn IS NOT NULL
        """, (actor_id,))
        
        for row in cur.fetchall():
            asn_data = lookup_asn(row["source_asn"])
            if asn_data.get("hits"):
                for hit in asn_data["hits"]:
                    if alert_bulletproof_asn(
                        actor_id,
                        row["source_asn"],
                        row["source_provider"] or "Unknown",
                        row["source_country"] or "Unknown",
                        hit.get("confidence", "MEDIUM")
                    ):
                        alerts_sent["bulletproof_asn"] += 1
        
        conn.close()
        
        logger.info(f"[TI-Alert] Checked actor {actor_id}: {alerts_sent}")
        
        return alerts_sent
        
    except Exception as e:
        logger.error(f"[TI-Alert] Error checking alerts for {actor_id}: {e}", exc_info=True)
        return alerts_sent
