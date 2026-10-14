"""
Threat Tracking Module
"""

from .fingerprinter import BehavioralFingerprinter
from .infrastructure import InfrastructureMapper
from .campaign import CampaignDetector
from .campaign_tracker import CampaignTracker
from .tracker import ThreatTracker

# Alerting
from .threat_tracking_alerts import (
    alert_new_actor,
    alert_recurring_actor,
    alert_new_campaign,
    alert_shared_infrastructure,
    check_and_send_all_alerts,
    send_daily_summary
)

# Threat Intelligence Integration
from .ti_feeds import (
    fetch_urlhaus,
    fetch_phishtank,
    fetch_spamhaus_drop,
    fetch_emergingthreats,
    fetch_abuseipdb,
    fetch_otx_indicators,
    fetch_misp_indicators,
    fetch_opencti_indicators,
    fetch_all_feeds
)

from .ti_cache import (
    get_cached,
    set_cached,
    cleanup_expired,
    get_cache_stats
)

from .ti_lookup import (
    lookup_ip,
    lookup_domain,
    lookup_ja3,
    lookup_asn,
    get_ti_stats
)

# Reputation Score & Classification
from .reputation_scorer import (
    calculate_reputation_score,
    update_actor_reputation,
    calculate_all_reputations
)

from .actor_classifier import (
    classify_actor,
    update_actor_classification,
    classify_all_actors
)

# Timeline & Story Mode
from .actor_timeline import (
    generate_timeline,
    get_timeline_summary
)

from .story_generator import (
    generate_story,
    export_story_to_markdown
)

# PDF Report Generation
from .report_generator import (
    generate_pdf_report,
    list_reports,
    delete_report
)

# TI Alerting
from .ti_alerting import (
    alert_ti_feed_hit,
    alert_ja3_known,
    alert_bulletproof_asn,
    alert_campaign_ti_link,
    alert_c2_infrastructure,
    check_and_send_ti_alerts_for_actor
)

__all__ = [
    # Core
    'BehavioralFingerprinter',
    'InfrastructureMapper',
    'CampaignDetector',
    'CampaignTracker',
    'ThreatTracker',
    # Alerting
    'alert_new_actor',
    'alert_recurring_actor',
    'alert_new_campaign',
    'alert_shared_infrastructure',
    'check_and_send_all_alerts',
    'send_daily_summary',
    # Threat Intelligence - Feeds
    'fetch_urlhaus',
    'fetch_phishtank',
    'fetch_spamhaus_drop',
    'fetch_emergingthreats',
    'fetch_abuseipdb',
    'fetch_otx_indicators',
    'fetch_misp_indicators',
    'fetch_opencti_indicators',
    'fetch_all_feeds',
    # Threat Intelligence - Cache
    'get_cached',
    'set_cached',
    'cleanup_expired',
    'get_cache_stats',
    # Threat Intelligence - Lookup
    'lookup_ip',
    'lookup_domain',
    'lookup_ja3',
    'lookup_asn',
    'get_ti_stats',
    # Reputation & Classification
    'calculate_reputation_score',
    'update_actor_reputation',
    'calculate_all_reputations',
    'classify_actor',
    'update_actor_classification',
    'classify_all_actors',
    # Timeline & Story Mode
    'generate_timeline',
    'get_timeline_summary',
    'generate_story',
    'export_story_to_markdown',
    # PDF Report Generation
    'generate_pdf_report',
    'list_reports',
    'delete_report',
    # TI Alerting
    'alert_ti_feed_hit',
    'alert_ja3_known',
    'alert_bulletproof_asn',
    'alert_campaign_ti_link',
    'alert_c2_infrastructure',
    'check_and_send_ti_alerts_for_actor'
]
