#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
🛡️ API RATE LIMITER - Protezione endpoint pubblici
═══════════════════════════════════════════════════════════════
Middleware FastAPI per limitare richieste per IP:
• Configurable limits per endpoint
• Storage counters in memoria (thread-safe)
• Response 429 quando limite superato
• Header X-RateLimit-* per transparency
═══════════════════════════════════════════════════════════════
"""

import time
from collections import defaultdict
from typing import Dict, Tuple
from threading import Lock
from fastapi import Request, HTTPException
from starlette.middleware.base import BaseHTTPMiddleware
import logging

logger = logging.getLogger("rate_limiter")


class RateLimiter:
    """Rate limiter con storage in memoria"""
    
    def __init__(self):
        self.counters = defaultdict(lambda: defaultdict(int))
        self.timestamps = defaultdict(lambda: defaultdict(float))
        self.lock = Lock()
    
    def is_allowed(self, client_ip: str, endpoint: str, max_requests: int, window_seconds: int) -> Tuple[bool, Dict]:
        """
        Verifica se la richiesta è permessa.
        
        Returns:
            (allowed: bool, info: dict con remaining, reset, etc.)
        """
        key = f"{client_ip}:{endpoint}"
        now = time.time()
        
        with self.lock:
            # Reset counter se finestra scaduta
            if now - self.timestamps[key][endpoint] > window_seconds:
                self.counters[key][endpoint] = 0
                self.timestamps[key][endpoint] = now
            
            # Incrementa counter
            self.counters[key][endpoint] += 1
            count = self.counters[key][endpoint]
            
            # Calcola reset time
            reset_time = int(self.timestamps[key][endpoint] + window_seconds)
            remaining = max(0, max_requests - count)
            
            return count <= max_requests, {
                'limit': max_requests,
                'remaining': remaining,
                'reset': reset_time,
                'current': count
            }


# Global instance
rate_limiter = RateLimiter()


# Config limits per endpoint
ENDPOINT_LIMITS = {
    '/api/phishing/analyze': {'max_requests': 100, 'window_seconds': 3600},  # 100 req/hour
    '/api/phishing/bulk': {'max_requests': 10, 'window_seconds': 3600},      # 10 bulk/hour
    '/api/phishing/screenshot': {'max_requests': 50, 'window_seconds': 3600}, # 50 screenshot/hour
    '/api/phishing/report': {'max_requests': 50, 'window_seconds': 3600},    # 50 PDF/hour
    '/api/phishing/trends': {'max_requests': 200, 'window_seconds': 3600},   # 200 trends/hour
}


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Middleware FastAPI per rate limiting"""
    
    async def dispatch(self, request: Request, call_next):
        # Skip rate limiting per path non configurati
        path = request.url.path
        
        if path not in ENDPOINT_LIMITS:
            return await call_next(request)
        
        # Estrai client IP
        client_ip = request.client.host if request.client else "unknown"
        
        # Get config per endpoint
        config = ENDPOINT_LIMITS[path]
        max_requests = config['max_requests']
        window_seconds = config['window_seconds']
        
        # Check rate limit
        allowed, info = rate_limiter.is_allowed(client_ip, path, max_requests, window_seconds)
        
        if not allowed:
            logger.warning(f"[RATE-LIMIT] Bloccato {client_ip} su {path} (limit: {max_requests}/{window_seconds}s)")
            raise HTTPException(
                status_code=429,
                detail={
                    "error": "Rate limit exceeded",
                    "message": f"Troppe richieste. Limite: {max_requests} richieste per {window_seconds} secondi",
                    "retry_after": info['reset'] - int(time.time())
                },
                headers={
                    'X-RateLimit-Limit': str(info['limit']),
                    'X-RateLimit-Remaining': '0',
                    'X-RateLimit-Reset': str(info['reset']),
                    'Retry-After': str(info['reset'] - int(time.time()))
                }
            )
        
        # Processa richiesta
        response = await call_next(request)
        
        # Aggiungi header rate limit
        response.headers['X-RateLimit-Limit'] = str(info['limit'])
        response.headers['X-RateLimit-Remaining'] = str(info['remaining'])
        response.headers['X-RateLimit-Reset'] = str(info['reset'])
        
        return response
