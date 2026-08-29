"""
AI Anomaly Engine - FASE 22 (Step 1)

Rilevamento anomalie ML sul traffico Suricata:
- Baseline automatica (statistiche orarie ultimi 7 giorni)
- Z-score per feature vs baseline
- IsolationForest (sklearn) su vettore feature
- Entropia Shannon porte/destinazioni (beaconing detection)
- Anomaly Score 0-100 combinato

NON duplica: anomaly_notifier (soglie statiche), uba_engine (utenti),
anomaly_explainer (riusato per spiegazioni).

Performance: baseline via cron 1h, check real-time ~1s
"""

import json
import math
import logging
import os
from datetime import datetime, timedelta
from collections import Counter, defaultdict
from typing import Dict, List, Optional

import numpy as np

logger = logging.getLogger(__name__)

BASELINE_PATH = "/opt/nanobot/data/anomaly_baseline.json"
EVE_PATH = "/var/log/suricata/eve.json"

# Pesi per score combinato
WEIGHTS = {'zscore': 0.5, 'isoforest': 0.3, 'entropy': 0.2}


# ============================================================
# Estrazione feature da eve.json
# ============================================================
def _read_recent_events(max_lines: int = 20000) -> List[Dict]:
    """Legge ultime righe di eve.json (pattern standard codebase)"""
    events = []
    try:
        if not os.path.exists(EVE_PATH):
            return events
        with open(EVE_PATH, 'r', errors='ignore') as f:
            lines = f.readlines()[-max_lines:]
        for line in lines:
            try:
                ev = json.loads(line)
                if ev.get('event_type') in ('alert', 'flow', 'netflow'):
                    events.append(ev)
            except:
                continue
    except Exception as e:
        logger.error(f"[AI-ANOMALY] Errore lettura eve.json: {e}")
    return events


def _extract_features(events: List[Dict]) -> Dict:
    """Estrae vettore feature da eventi"""
    src_ips = set()
    dst_ips = set()
    dst_ports = Counter()
    high_sev = 0

    for ev in events:
        src = ev.get('src_ip')
        dst = ev.get('dest_ip')
        port = ev.get('dest_port')
        sev = ev.get('alert', {}).get('severity', 0)

        if src: src_ips.add(src)
        if dst: dst_ips.add(dst)
        if port: dst_ports[port] += 1
        if sev >= 3: high_sev += 1

    return {
        'events': len(events),
        'unique_src': len(src_ips),
        'unique_dst': len(dst_ips),
        'unique_ports': len(dst_ports),
        'high_sev': high_sev,
        '_ports_counter': dst_ports,
        '_dst_counter': Counter(dst_ips),
    }


def _shannon_entropy(counter: Counter) -> float:
    """Entropia Shannon (0 = tutto uguale, alta = distribuito)"""
    total = sum(counter.values())
    if total == 0:
        return 0.0
    entropy = 0.0
    for count in counter.values():
        p = count / total
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


# ============================================================
# Baseline automatica
# ============================================================
def build_baseline(days: int = 7) -> Dict:
    """
    Costruisce baseline oraria dagli eventi recenti.
    Calcola media/std per ogni feature + campioni per IsolationForest.
    """
    events = _read_recent_events(max_lines=100000)
    if not events:
        logger.warning("[AI-ANOMALY] Nessun evento per baseline")
        return {}

    # Raggruppa per ora
    hourly = defaultdict(list)
    for ev in events:
        ts = ev.get('timestamp', '')
        try:
            dt = datetime.fromisoformat(ts.replace('Z', '+00:00'))
            key = dt.strftime('%Y-%m-%d %H:00')
            hourly[key].append(ev)
        except:
            continue

    # Estrai feature per ogni ora
    samples = []
    for hour_key, hour_events in hourly.items():
        f = _extract_features(hour_events)
        samples.append([
            f['events'], f['unique_src'], f['unique_dst'],
            f['unique_ports'], f['high_sev']
        ])

    if not samples:
        return {}

    arr = np.array(samples, dtype=float)
    mean = arr.mean(axis=0)
    std = arr.std(axis=0)
    std[std == 0] = 1.0  # Evita divisione per zero

    baseline = {
        'built_at': datetime.now().isoformat(),
        'hours_analyzed': len(samples),
        'feature_names': ['events', 'unique_src', 'unique_dst', 'unique_ports', 'high_sev'],
        'mean': mean.tolist(),
        'std': std.tolist(),
        'samples': samples,
    }

    with open(BASELINE_PATH, 'w') as f:
        json.dump(baseline, f)

    logger.info(f"[AI-ANOMALY] Baseline costruita su {len(samples)} ore")
    return baseline


def load_baseline() -> Optional[Dict]:
    """Carica baseline salvata"""
    try:
        if os.path.exists(BASELINE_PATH):
            with open(BASELINE_PATH, 'r') as f:
                return json.load(f)
    except Exception as e:
        logger.error(f"[AI-ANOMALY] Errore load baseline: {e}")
    return None


# ============================================================
# Scoring ML
# ============================================================
def zscore_component(current: Dict, baseline: Dict) -> float:
    """Z-score massimo normalizzato 0-100"""
    mean = np.array(baseline['mean'])
    std = np.array(baseline['std'])
    curr = np.array([
        current['events'], current['unique_src'], current['unique_dst'],
        current['unique_ports'], current['high_sev']
    ], dtype=float)

    z = np.abs((curr - mean) / std)
    max_z = float(z.max())

    # Normalizza: z=0 → 0, z>=4 → 100
    return min(100.0, (max_z / 4.0) * 100.0)


def isoforest_component(current: Dict, baseline: Dict) -> float:
    """IsolationForest score normalizzato 0-100"""
    try:
        from sklearn.ensemble import IsolationForest

        samples = np.array(baseline['samples'], dtype=float)
        if len(samples) < 10:
            return 0.0

        model = IsolationForest(contamination=0.05, random_state=42, n_estimators=100)
        model.fit(samples)

        curr = np.array([[
            current['events'], current['unique_src'], current['unique_dst'],
            current['unique_ports'], current['high_sev']
        ]], dtype=float)

        # score_samples: più negativo = più anomalo
        score = model.score_samples(curr)[0]

        # Normalizza: score ~0 (normale) → 0, score <= -0.5 (anomalo) → 100
        anomaly = max(0.0, -score - 0.0)
        return min(100.0, (anomaly / 0.5) * 100.0)
    except Exception as e:
        logger.error(f"[AI-ANOMALY] Errore IsolationForest: {e}")
        return 0.0


def entropy_component(current: Dict) -> float:
    """
    Entropia porte: bassa entropia + alto volume = beaconing sospetto.
    Ritorna 0-100 (alto = sospetto).
    """
    ports_counter = current.get('_ports_counter', Counter())
    total = sum(ports_counter.values())

    if total < 50:
        return 0.0  # Poco traffico, non valutabile

    entropy = _shannon_entropy(ports_counter)
    max_entropy = math.log2(max(len(ports_counter), 2))
    normalized = entropy / max_entropy if max_entropy > 0 else 1.0

    # Bassa entropia normalizzata (< 0.3) con volume alto = beaconing
    if normalized < 0.3 and total > 200:
        return min(100.0, (0.3 - normalized) / 0.3 * 100.0)
    return 0.0


def compute_anomaly_score(window_minutes: int = 60) -> Dict:
    """
    Calcola anomaly score 0-100 combinando i 3 componenti ML.
    """
    baseline = load_baseline()
    if not baseline:
        baseline = build_baseline()
    if not baseline:
        return {'score': 0, 'error': 'baseline non disponibile'}

    # Eventi recenti nella finestra
    events = _read_recent_events()
    cutoff = datetime.now() - timedelta(minutes=window_minutes)
    recent = []
    for ev in events:
        try:
            ts = datetime.fromisoformat(ev.get('timestamp', '').replace('Z', '+00:00'))
            if ts.replace(tzinfo=None) >= cutoff:
                recent.append(ev)
        except:
            continue

    current = _extract_features(recent)

    z = zscore_component(current, baseline)
    iso = isoforest_component(current, baseline)
    ent = entropy_component(current)

    score = (WEIGHTS['zscore'] * z +
             WEIGHTS['isoforest'] * iso +
             WEIGHTS['entropy'] * ent)

    level = get_anomaly_level(score)
    return {
        'score': round(min(100.0, score), 1),
        'level': level,
        'components': {
            'zscore': round(z, 1),
            'isoforest': round(iso, 1),
            'entropy': round(ent, 1),
        },
        'current_features': {
            k: v for k, v in current.items() if not k.startswith('_')
        },
        'baseline_mean': {
            baseline['feature_names'][i]: round(baseline['mean'][i], 1)
            for i in range(len(baseline['feature_names']))
        },
        'window_minutes': window_minutes,
        'computed_at': datetime.now().isoformat(),
    }


def get_anomaly_level(score: float) -> str:
    """Livello anomalia"""
    if score >= 75:
        return 'CRITICAL'
    elif score >= 50:
        return 'HIGH'
    elif score >= 25:
        return 'MEDIUM'
    return 'LOW'


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print("🚀 AI Anomaly Engine - build baseline + score")
    build_baseline()
    result = compute_anomaly_score()
    print(json.dumps(result, indent=2))
    print(f"\n🎯 Livello: {get_anomaly_level(result['score'])}")
