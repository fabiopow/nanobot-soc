# modules/fusion/__init__.py
from .fusion_engine import correlate_flows_with_processes
from .fusion_core import fuse_event

__all__ = ["fuse_event"]
