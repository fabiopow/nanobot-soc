"""
Comandi Telegram per Threat Tracking Module
Sotto-comandi: /auto_investigate track <action> [args]
"""
import logging
from datetime import datetime

logger = logging.getLogger(__name__)


def handle_tracking_command(parts) -> str:
    """
    Entry point per /auto_investigate track <action> [args]
    
    Actions:
    - actor <actor_id>      : Mostra profilo completo attore
    - ip <ip>               : Traccia manualmente un IP
    - list [limit]          : Lista threat actors tracciati
    - infra <ip>            : Mostra infrastruttura IP
    - sessions <actor_id>   : Lista sessioni attore
    - stats                 : Statistiche globali tracking
    """
    if len(parts) < 3:
        return _tracking_help()
    
    action = parts[2].lower()
    
    if action == "actor":
        return _handle_track_actor(parts)
    elif action == "ip":
        return _handle_track_ip(parts)
    elif action == "list":
        return _handle_track_list(parts)
    elif action == "infra":
        return _handle_track_infra(parts)
    elif action == "sessions":
        return _handle_track_sessions(parts)
    elif action == "stats":
        return _handle_track_stats()
    else:
        return f"❌ Azione non valida: `{action}`\n\n{_tracking_help()}"


def _tracking_help() -> str:
    """Help per comandi tracking"""
    return """🎯 **Threat Tracking Commands**

**Uso**: `/auto_investigate track <action> [args]`

**Actions disponibili:**
• `actor <actor_id>` - Profilo completo attore
• `ip <ip>` - Traccia IP manualmente  
• `list [limit]` - Lista threat actors
• `infra <ip>` - Mappa infrastruttura
• `sessions <actor_id>` - Sessioni attore
• `stats` - Statistiche globali

**Esempi:**
• `/auto_investigate track actor actor_f57bfa228907`
• `/auto_investigate track ip 203.0.113.5`
• `/auto_investigate track list 20`
"""


def _handle_track_actor(parts) -> str:
    """Mostra profilo completo di un attore"""
    if len(parts) < 4:
        return "❌ **Uso**: `/auto_investigate track actor <actor_id>`"
    
    actor_id = parts[3].strip()
    
    try:
        from .tracker import ThreatTracker
        tracker = ThreatTracker()
        profile = tracker.get_actor_profile(actor_id)
        tracker.close()
        
        if not profile:
            return f"❌ Attore `{actor_id}` non trovato"
        
        actor = profile['actor']
        infra = profile['infrastructure']
        sessions = profile['sessions']
        fp = profile['fingerprint']
        
        # Format output
        lines = [
            f"🎯 **Threat Actor Profile**",
            f"**ID:** `{actor['actor_id']}`",
            f"",
            f"📊 **Statistiche:**",
            f"• Sessioni totali: **{actor['total_sessions']}**",
            f"• Prima visto: {actor['first_seen']}",
            f"• Ultima attività: {actor['last_seen']}",
            f"• Confidence: {actor['confidence']:.2f}",
            f"",
            f"🗺️ **Infrastrutture ({len(infra)}):**"
        ]
        
        for i in infra[:5]:  # Max 5
            lines.append(f"• **{i['asn']}** ({i['country']}) - {i['provider']} - {i['subnet']}")
        
        if len(infra) > 5:
            lines.append(f"  ...e altre {len(infra)-5}")
        
        lines.append(f"")
        lines.append(f"⏱️ **Ultime sessioni ({len(sessions)}):**")
        
        for s in sessions[:5]:  # Max 5
            sid = s.get('session_id') or ''
            sev = s.get('severity_max') or 'N/A'
            ip_src = s.get('source_ip') or 'N/A'
            lines.append(f"• `{sid[:30]}...` ({sev}) - {ip_src}")
        if fp:
            lines.append(f"")
            lines.append(f"🔬 **Fingerprint:**")
            fp_hash = actor.get('fingerprint_hash') or ''
            lines.append(f"• Hash: `{fp_hash[:16]}...`")
            try:
                import json
                ttps = json.loads(fp['ttp_patterns']) if fp['ttp_patterns'] else []
                lines.append(f"• TTPs: {', '.join(ttps[:5]) or 'N/A'}")
            except:
                pass
        
        return '\n'.join(lines)
        
    except Exception as e:
        logger.error(f"[CommandsTracking] Error track actor: {e}", exc_info=True)
        return f"❌ Errore: `{str(e)[:200]}`"


def _handle_track_ip(parts) -> str:
    """Traccia manualmente un IP"""
    if len(parts) < 4:
        return "❌ **Uso**: `/auto_investigate track ip <ip>`"
    
    target_ip = parts[3].strip()
    
    try:
        from .tracker import ThreatTracker
        tracker = ThreatTracker()
        
        # Costruisci session data minimale (solo IP, no eventi)
        session_data = {
            "start_time": datetime.now().isoformat(),
            "end_time": datetime.now().isoformat(),
            "duration_seconds": 0,
            "ttps": [],
            "ja3_fingerprints": [],
            "target_ports": [],
            "target_services": [],
            "max_severity": "INFO",
            "events": []
        }
        
        result = tracker.process_attack(target_ip, session_data)
        tracker.close()
        
        lines = [
            f"🎯 **IP Tracciato Manualmente**",
            f"**IP:** `{target_ip}`",
            f"",
            f"✅ **Attore identificato:** `{result['actor_id']}`",
            f"• Session: `{result['session_id'][:30]}...`",
            f"• Nuovo attore: {'🆕 Sì' if result['isNewActor'] else 'No (già visto)'}",
            f"",
            f"🗺️ **Infrastruttura:**",
            f"• ASN: {result['infrastructure']['asn']}",
            f"• Country: {result['infrastructure']['country']}",
            f"• Provider: {result['infrastructure']['provider']}",
            f"• Subnet: {result['infrastructure']['subnet']}",
            f"",
            f"💡 Usa `/auto_investigate track actor {result['actor_id']}` per dettagli completi"
        ]
        
        return '\n'.join(lines)
        
    except Exception as e:
        logger.error(f"[CommandsTracking] Error track IP: {e}", exc_info=True)
        return f"❌ Errore: `{str(e)[:200]}`"


def _handle_track_list(parts) -> str:
    """Lista threat actors tracciati"""
    limit = 20
    if len(parts) >= 4:
        try:
            limit = int(parts[3].strip())
            limit = min(limit, 100)  # Max 100
        except:
            pass
    
    try:
        from .tracker import ThreatTracker
        tracker = ThreatTracker()
        actors = tracker.get_all_actors(limit=limit)
        tracker.close()
        
        if not actors:
            return "📭 **Nessun threat actor tracciato**\n\nIl tracking è attivo ma non sono ancora stati identificati attori."
        
        lines = [f"🎯 **Threat Actors Tracciati ({len(actors)})**", ""]
        
        for i, actor in enumerate(actors, 1):
            lines.append(
                f"**{i}.** `{actor['actor_id']}`\n"
                f"   • Sessioni: **{actor['total_sessions']}**\n"
                f"   • Ultima attività: {actor['last_seen'][:16]}\n"
                f"   • Confidence: {actor['confidence']:.2f}"
            )
        
        lines.append(f"")
        lines.append(f"💡 Usa `/auto_investigate track actor <actor_id>` per dettagli")
        
        return '\n'.join(lines)
        
    except Exception as e:
        logger.error(f"[CommandsTracking] Error track list: {e}", exc_info=True)
        return f"❌ Errore: `{str(e)[:200]}`"


def _handle_track_infra(parts) -> str:
    """Mostra infrastruttura per un IP"""
    if len(parts) < 4:
        return "❌ **Uso**: `/auto_investigate track infra <ip>`"
    
    target_ip = parts[3].strip()
    
    try:
        from .infrastructure import InfrastructureMapper
        mapper = InfrastructureMapper()
        infra = mapper.map_infrastructure(target_ip, "manual_query")
        
        # Cerca altri attori che usano stessa infrastruttura
        same_asn = mapper.find_same_infrastructure(asn=infra['asn'])
        same_provider = mapper.find_same_infrastructure(provider=infra['provider'])
        
        mapper.close()
        
        lines = [
            f"🗺️ **Infrastructure Mapping**",
            f"**IP:** `{target_ip}`",
            f"",
            f"📡 **Network:**",
            f"• ASN: **{infra['asn']}**",
            f"• ASN Name: {infra['asn_name']}",
            f"• Country: {infra['country']}",
            f"• Provider: **{infra['provider']}**",
            f"• Subnet: {infra['subnet']}",
            f"",
            f"🔗 **Correlazioni:**",
            f"• Stesso ASN: {len(same_asn)} attori",
            f"• Stesso Provider: {len(same_provider)} attori"
        ]
        
        if same_asn and len(same_asn) > 1:
            lines.append(f"")
            lines.append(f"**Attori stesso ASN:**")
            for aid in same_asn[:5]:
                lines.append(f"• `{aid}`")
        
        return '\n'.join(lines)
        
    except Exception as e:
        logger.error(f"[CommandsTracking] Error track infra: {e}", exc_info=True)
        return f"❌ Errore: `{str(e)[:200]}`"


def _handle_track_sessions(parts) -> str:
    """Lista sessioni per un attore"""
    if len(parts) < 4:
        return "❌ **Uso**: `/auto_investigate track sessions <actor_id>`"
    
    actor_id = parts[3].strip()
    
    try:
        from .tracker import ThreatTracker
        tracker = ThreatTracker()
        profile = tracker.get_actor_profile(actor_id)
        tracker.close()
        
        if not profile:
            return f"❌ Attore `{actor_id}` non trovato"
        
        sessions = profile['sessions']
        
        if not sessions:
            return f"📭 Nessuna sessione per attore `{actor_id}`"
        
        lines = [
            f"⏱️ **Sessioni Attore** `{actor_id}`",
            f"**Totale:** {len(sessions)} sessioni",
            ""
        ]
        
        for s in sessions[:15]:  # Max 15
            start = s['start_time'][:16] if s['start_time'] else 'N/A'
            lines.append(
                f"**{s['session_id'][:25]}...**\n"
                f"   • IP: `{s['source_ip']}`\n"
                f"   • Severity: **{s['severity_max']}**\n"
                f"   • Start: {start}\n"
                f"   • Duration: {s['duration_seconds']}s\n"
                f"   • Alerts: {s['alert_count']}"
            )
        
        if len(sessions) > 15:
            lines.append(f"\n...e altre {len(sessions)-15} sessioni")
        
        return '\n'.join(lines)
        
    except Exception as e:
        logger.error(f"[CommandsTracking] Error track sessions: {e}", exc_info=True)
        return f"❌ Errore: `{str(e)[:200]}`"


def _handle_track_stats() -> str:
    """Statistiche globali tracking"""
    try:
        import sqlite3
        conn = sqlite3.connect("/opt/nanobot/data/threat_tracking.db")
        cur = conn.cursor()
        
        # Counts
        cur.execute("SELECT COUNT(*) FROM threat_actors")
        total_actors = cur.fetchone()[0]
        
        cur.execute("SELECT COUNT(*) FROM attack_sessions")
        total_sessions = cur.fetchone()[0]
        
        cur.execute("SELECT COUNT(DISTINCT asn) FROM infrastructure WHERE asn != 'UNKNOWN'")
        total_asns = cur.fetchone()[0]
        
        cur.execute("SELECT COUNT(DISTINCT provider) FROM infrastructure WHERE provider != 'Unknown Provider'")
        total_providers = cur.fetchone()[0]
        
        # Top provider
        cur.execute("""
            SELECT provider, COUNT(DISTINCT actor_id) as actors 
            FROM infrastructure 
            WHERE provider != 'Unknown Provider'
            GROUP BY provider 
            ORDER BY actors DESC 
            LIMIT 3
        """)
        top_providers = cur.fetchall()
        
        # Attori più attivi
        cur.execute("""
            SELECT actor_id, total_sessions, last_seen 
            FROM threat_actors 
            ORDER BY total_sessions DESC 
            LIMIT 3
        """)
        top_actors = cur.fetchall()
        
        conn.close()
        
        lines = [
            f"📊 **Threat Tracking Statistics**",
            f"",
            f"**Totale:**",
            f"• Threat Actors: **{total_actors}**",
            f"• Sessioni: **{total_sessions}**",
            f"• ASN unici: **{total_asns}**",
            f"• Providers: **{total_providers}**",
            f"",
            f"🏆 **Top Provider:**"
        ]
        
        for p, count in top_providers:
            lines.append(f"• {p}: {count} attori")
        
        lines.append(f"")
        lines.append(f"🎯 **Top Actors (per sessioni):**")
        
        for actor_id, sessions, last in top_actors:
            lines.append(f"• `{actor_id}`: **{sessions}** sessioni (last: {last[:16]})")
        
        return '\n'.join(lines)
        
    except Exception as e:
        logger.error(f"[CommandsTracking] Error track stats: {e}", exc_info=True)
        return f"❌ Errore: `{str(e)[:200]}`"
