# modules/fusion/fusion_cache.py

import time

class FusionCache:
    def __init__(self, ttl=5):
        self.ttl = ttl
        self.cache = {}

    def set(self, inode, process_info):
        self.cache[inode] = {
            "data": process_info,
            "ts": time.time()
        }

    def get(self, inode):
        entry = self.cache.get(inode)
        if not entry:
            return None

        if time.time() - entry["ts"] > self.ttl:
            del self.cache[inode]
            return None

        return entry["data"]

    def cleanup(self):
        now = time.time()
        expired = [k for k, v in self.cache.items() if now - v["ts"] > self.ttl]
        for k in expired:
            del self.cache[k]
