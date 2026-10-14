#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
📸 PHISHING SCREENSHOT ENGINE (ASYNC)
═══════════════════════════════════════════════════════════════
Cattura screenshot di siti sospetti per evidenza forense.
Usa Playwright ASYNC API (compatibile con FastAPI asyncio).
═══════════════════════════════════════════════════════════════
"""

import logging
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict

logger = logging.getLogger("phishing_screenshot")

EVIDENCE_DIR = Path('/opt/nanobot/data/phishing_evidence')
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)


class ScreenshotEngine:
    """Engine per screenshot di siti sospetti (async)"""
    
    def __init__(self, timeout: int = 15000):
        self.timeout = timeout
    
    async def capture(self, url: str, full_page: bool = True) -> Optional[Dict]:
        """
        Cattura screenshot di un URL (async).
        
        Returns:
            Dict con path, metadata, oppure None se fallito
        """
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        try:
            from playwright.async_api import async_playwright
            
            # Genera filename unico basato su URL + timestamp
            url_hash = hashlib.md5(url.encode()).hexdigest()[:8]
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"screenshot_{timestamp}_{url_hash}.png"
            filepath = EVIDENCE_DIR / filename
            
            logger.info(f"[SCREENSHOT] Cattura {url}")
            
            async with async_playwright() as p:
                browser = await p.chromium.launch(
                    headless=True,
                    args=['--no-sandbox', '--disable-dev-shm-usage']
                )
                
                context = await browser.new_context(
                    viewport={'width': 1920, 'height': 1080},
                    user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
                )
                
                page = await context.new_page()
                
                # Naviga con timeout
                try:
                    await page.goto(url, timeout=self.timeout, wait_until='domcontentloaded')
                    await page.wait_for_timeout(2000)  # Aspetta 2s per rendering
                    
                    # Cattura screenshot
                    await page.screenshot(path=str(filepath), full_page=full_page)
                    
                    # Raccogli metadata
                    metadata = {
                        'title': await page.title(),
                        'final_url': page.url,
                        'status': 'success',
                        'timestamp': datetime.now().isoformat(),
                        'file_size': filepath.stat().st_size
                    }
                    
                except Exception as nav_err:
                    logger.warning(f"[SCREENSHOT] Navigation warning: {nav_err}")
                    # Prova comunque a catturare quello che c'è
                    try:
                        await page.screenshot(path=str(filepath), full_page=False)
                        metadata = {
                            'title': 'Navigation failed',
                            'final_url': url,
                            'status': 'partial',
                            'error': str(nav_err),
                            'timestamp': datetime.now().isoformat(),
                            'file_size': filepath.stat().st_size
                        }
                    except:
                        raise nav_err
                
                finally:
                    await context.close()
                    await browser.close()
            
            result = {
                'path': str(filepath),
                'filename': filename,
                'url': url,
                'metadata': metadata,
                'success': True
            }
            
            logger.info(f"[SCREENSHOT] Completato: {filename} ({metadata['file_size']} bytes)")
            return result
            
        except ImportError:
            logger.error("[SCREENSHOT] Playwright non installato")
            return {'success': False, 'error': 'Playwright non installato'}
        except Exception as e:
            logger.error(f"[SCREENSHOT] Errore: {e}", exc_info=True)
            return {'success': False, 'error': str(e), 'url': url}
    
    def list_screenshots(self, limit: int = 50) -> list:
        """Lista screenshot disponibili"""
        screenshots = []
        for f in sorted(EVIDENCE_DIR.glob('screenshot_*.png'), reverse=True)[:limit]:
            screenshots.append({
                'filename': f.name,
                'path': str(f),
                'size': f.stat().st_size,
                'created': datetime.fromtimestamp(f.stat().st_mtime).isoformat()
            })
        return screenshots


# Singleton
_engine_instance = None

def get_screenshot_engine() -> ScreenshotEngine:
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = ScreenshotEngine()
    return _engine_instance
