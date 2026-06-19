# modules/fusion/time_sync.py

import time

class TimeSync:
    def __init__(self, tolerance_ms=500):
        self.tolerance = tolerance_ms / 1000.0

    def is_within_window(self, event_ts, process_ts):
        """
        Verifica se due timestamp sono abbastanza vicini.
        """
        return abs(event_ts - process_ts) <= self.tolerance
