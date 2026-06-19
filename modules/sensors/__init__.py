# /opt/nanobot/modules/sensors/__init__.py
from .socket_shifter import build_socket_table
from .mem_hunter import scan_memory_processes

"""
Nanobot Sensors Package
Espone le primitive principali per la correlazione Socket ↔ PID.
"""

from .socket_shifter import (
    build_socket_table,
    get_pid_for_flow,
    get_realtime_process_list,
)
