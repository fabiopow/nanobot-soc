"""
Predictive Threat Intelligence - FASE 41
Forecasting alerts futuri con Exponential Smoothing (ETS) e analisi trend
"""
import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional
import logging

logger = logging.getLogger(__name__)

DB_PATH = '/opt/nanobot/data/nanobot_soc.db'
FORECAST_CACHE = Path('/opt/nanobot/data/forecast_cache.json')


def get_alerts_time_series(days: int = 90, granularity: str = 'hour') -> List[Dict]:
    """
    Estrae time series di alerts dal database.
    
    Args:
        days: Giorni di storico da analizzare
        granularity: 'hour' o 'day'
    
    Returns:
        Lista di {timestamp, count, severity}
    """
    try:
        if not Path(DB_PATH).exists():
            logger.warning(f"DB not found: {DB_PATH}")
            return []
        
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Verifica se tabella alerts esiste
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='alerts'")
        if not cursor.fetchone():
            # Prova tabella alternativa
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%alert%'")
            tables = [r[0] for r in cursor.fetchall()]
            logger.warning(f"Table 'alerts' not found. Available: {tables}")
            conn.close()
            return []
        
        since = (datetime.now() - timedelta(days=days)).isoformat()
        
        if granularity == 'hour':
            fmt = '%Y-%m-%d %H:00:00'
        else:
            fmt = '%Y-%m-%d'
        
        # Query alerts raggruppati per timestamp
        query = f"""
            SELECT 
                strftime('{fmt}', timestamp) as period,
                COUNT(*) as count,
                severity
            FROM alerts
            WHERE timestamp >= ?
            GROUP BY period, severity
            ORDER BY period
        """
        
        cursor.execute(query, (since,))
        rows = cursor.fetchall()
        conn.close()
        
        # Aggrega per periodo
        series = {}
        for row in rows:
            period = row['period']
            if period not in series:
                series[period] = {'timestamp': period, 'count': 0, 'critical': 0, 'high': 0}
            series[period]['count'] += row['count']
            if row['severity'] in ('CRITICAL', 'critical'):
                series[period]['critical'] += row['count']
            elif row['severity'] in ('HIGH', 'high'):
                series[period]['high'] += row['count']
        
        return sorted(series.values(), key=lambda x: x['timestamp'])
        
    except Exception as e:
        logger.error(f"Error getting alerts time series: {e}")
        return []


def forecast_alerts(
    history_days: int = 90,
    forecast_hours: int = 24,
    method: str = 'ets'
) -> Dict:
    """
    Prevede volume alerts futuro usando Exponential Smoothing.
    
    Args:
        history_days: Giorni di storico per training
        forecast_hours: Ore da prevedere
        method: 'ets' (Exponential Smoothing) o 'linear'
    
    Returns:
        Dict con forecast e confidence intervals
    """
    try:
        import pandas as pd
        from statsmodels.tsa.holtwinters import ExponentialSmoothing
        
        # Ottieni time series storica
        series = get_alerts_time_series(days=history_days, granularity='hour')
        
        if len(series) < 24:
            return {
                "success": False,
                "error": "Insufficient historical data (need at least 24 hours)",
                "data_points": len(series)
            }
        
        # Converti in pandas Series
        df = pd.DataFrame(series)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df = df.set_index('timestamp')
        df = df.asfreq('H', fill_value=0)  # Frequency oraria, riempi gap con 0
        
        values = df['count'].values
        
        # Exponential Smoothing (ETS)
        try:
            model = ExponentialSmoothing(
                values,
                trend='add',
                seasonal='add',
                seasonal_periods=24  # Pattern giornaliero
            )
            fit = model.fit(optimized=True)
            
            # Forecast
            forecast = fit.forecast(forecast_hours)
            
            # Confidence intervals (approximate)
            residuals = fit.resid
            std_error = residuals.std()
            
            forecast_with_ci = []
            for i, (idx, val) in enumerate(zip(df.index[-forecast_hours:], forecast)):
                forecast_with_ci.append({
                    "timestamp": (df.index[-1] + timedelta(hours=i+1)).isoformat(),
                    "predicted_count": float(max(0, val)),
                    "lower_bound": float(max(0, val - 1.96 * std_error)),
                    "upper_bound": float(val + 1.96 * std_error)
                })
            
        except Exception as e:
            logger.warning(f"ETS failed, falling back to linear: {e}")
            # Fallback: media mobile
            avg = values[-24:].mean() if len(values) >= 24 else values.mean()
            forecast_with_ci = [
                {
                    "timestamp": (datetime.now() + timedelta(hours=i+1)).isoformat(),
                    "predicted_count": float(avg),
                    "lower_bound": float(avg * 0.8),
                    "upper_bound": float(avg * 1.2)
                }
                for i in range(forecast_hours)
            ]
        
        # Calcola trend
        recent_avg = values[-24:].mean() if len(values) >= 24 else values.mean()
        previous_avg = values[-48:-24].mean() if len(values) >= 48 else recent_avg
        trend_pct = ((recent_avg - previous_avg) / previous_avg * 100) if previous_avg > 0 else 0
        
        # Rischio previsto
        predicted_total = sum([f['predicted_count'] for f in forecast_with_ci])
        risk_level = 'CRITICAL' if predicted_total > 1000 else \
                    'HIGH' if predicted_total > 500 else \
                    'MEDIUM' if predicted_total > 100 else 'LOW'
        
        return {
            "success": True,
            "method": method,
            "history_days": history_days,
            "forecast_hours": forecast_hours,
            "data_points": len(series),
            "forecast": forecast_with_ci,
            "summary": {
                "predicted_total_alerts": int(predicted_total),
                "avg_alerts_per_hour": round(predicted_total / forecast_hours, 2),
                "peak_hour": max(forecast_with_ci, key=lambda x: x['predicted_count'])['timestamp'],
                "trend_percentage": round(trend_pct, 2),
                "trend_direction": "increasing" if trend_pct > 10 else "decreasing" if trend_pct < -10 else "stable",
                "risk_level": risk_level
            },
            "generated_at": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Error in forecast: {e}", exc_info=True)
        return {
            "success": False,
            "error": str(e)
        }


def threat_probability_score(ip: str, days: int = 30) -> Dict:
    """
    Calcola probability score che un IP genererà threat futuri.
    
    Basato su:
    - Storico alerts (40%)
    - Severity media (30%)
    - Recenza attività (20%)
    - Frequency (10%)
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        since = (datetime.now() - timedelta(days=days)).isoformat()
        
        # Storico alerts IP
        # Prova diverse possibili colonne/tabelle
        query = """
            SELECT COUNT(*) as total_alerts,
                   AVG(CASE WHEN severity IN ('CRITICAL', 'HIGH', 'critical', 'high') THEN 1 ELSE 0 END) as high_sev_ratio,
                   MAX(timestamp) as last_seen
            FROM alerts
            WHERE (source_ip = ? OR src_ip = ? OR ip = ?) AND timestamp >= ?
        """
        try:
            cursor.execute(query, (ip, ip, ip, since))
        except sqlite3.OperationalError:
            # Fallback: prova tabella alternative
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%alert%'")
            alt_table = cursor.fetchone()
            if alt_table:
                cursor.execute(f"SELECT COUNT(*) FROM {alt_table[0]}")
            else:
                conn.close()
                return {"ip": ip, "probability_score": 0, "risk_level": "NONE", "note": "No alerts table"}
        
        row = cursor.fetchone()
        conn.close()
        
        if not row or row[0] == 0:
            return {
                "ip": ip,
                "probability_score": 0,
                "risk_level": "NONE",
                "factors": {}
            }
        
        total_alerts = row[0]
        high_sev_ratio = row[1] or 0
        last_seen = row[2]
        
        # Calcolo componenti score
        # 1. Volume score (0-100)
        volume_score = min(100, total_alerts * 2)
        
        # 2. Severity score (0-100)
        severity_score = high_sev_ratio * 100
        
        # 3. Recency score (0-100)
        if last_seen:
            try:
                last_seen_dt = datetime.fromisoformat(last_seen.replace('Z', '+00:00'))
                hours_ago = (datetime.now(last_seen_dt.tzinfo) - last_seen_dt).total_seconds() / 3600
                recency_score = max(0, 100 - (hours_ago / 24 * 10))  # Decade in 10 giorni
            except:
                recency_score = 50
        else:
            recency_score = 0
        
        # 4. Frequency score (0-100)
        days_active = days
        frequency_score = min(100, (total_alerts / days_active) * 20)
        
        # Weighted average
        probability = (
            volume_score * 0.40 +
            severity_score * 0.30 +
            recency_score * 0.20 +
            frequency_score * 0.10
        )
        
        risk_level = 'CRITICAL' if probability >= 80 else \
                    'HIGH' if probability >= 60 else \
                    'MEDIUM' if probability >= 40 else \
                    'LOW' if probability >= 20 else 'MINIMAL'
        
        return {
            "ip": ip,
            "probability_score": round(probability, 2),
            "risk_level": risk_level,
            "factors": {
                "total_alerts": total_alerts,
                "high_severity_ratio": round(high_sev_ratio, 3),
                "hours_since_last_seen": round(hours_ago, 1) if 'hours_ago' in locals() else None,
                "alerts_per_day": round(total_alerts / days_active, 2)
            },
            "component_scores": {
                "volume": round(volume_score, 1),
                "severity": round(severity_score, 1),
                "recency": round(recency_score, 1),
                "frequency": round(frequency_score, 1)
            },
            "period_days": days,
            "generated_at": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Error calculating threat probability: {e}")
        return {"ip": ip, "probability_score": 0, "error": str(e)}


def cache_forecast(result: Dict, ttl_minutes: int = 60):
    """Cache forecast per evitare ricalcoli."""
    try:
        cache = {
            "timestamp": datetime.now().isoformat(),
            "ttl_minutes": ttl_minutes,
            "data": result
        }
        FORECAST_CACHE.write_text(json.dumps(cache, indent=2))
    except Exception as e:
        logger.warning(f"Cache write failed: {e}")


def get_cached_forecast() -> Optional[Dict]:
    """Ritorna forecast cached se valido."""
    try:
        if not FORECAST_CACHE.exists():
            return None
        
        cache = json.loads(FORECAST_CACHE.read_text())
        cache_time = datetime.fromisoformat(cache["timestamp"])
        ttl = cache.get("ttl_minutes", 60)
        
        if (datetime.now() - cache_time).total_seconds() / 60 < ttl:
            return cache["data"]
        
        return None
        
    except Exception:
        return None


if __name__ == '__main__':
    # Test
    print("🧪 Test Threat Forecaster...")
    
    result = forecast_alerts(history_days=30, forecast_hours=24)
    print(f"Forecast success: {result.get('success')}")
    
    if result.get('success'):
        print(f"Predicted alerts (24h): {result['summary']['predicted_total_alerts']}")
        print(f"Trend: {result['summary']['trend_direction']} ({result['summary']['trend_percentage']}%)")
        print(f"Risk level: {result['summary']['risk_level']}")
    
    # Test threat probability
    prob = threat_probability_score("192.168.1.1", days=30)
    print(f"\nThreat probability test: {prob.get('probability_score')}/100 ({prob.get('risk_level')})")
