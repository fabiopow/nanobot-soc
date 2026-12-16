# modules/fusion/process_identity.py
import os
import pwd
import socket
import struct

class ProcessIdentity:
    def __init__(self):
        pass

    def _ip_to_hex(self, ip_str):
        return hex(struct.unpack("<L", socket.inet_aton(ip_str))[0])[2:].upper().zfill(8)

    def get_inode_from_socket(self, target_ip, target_port):
        """Trova l'inode del socket analizzando /proc/net/tcp"""
        target_hex_ip = self._ip_to_hex(target_ip)
        target_hex_port = hex(int(target_port))[2:].upper().zfill(4)
        target_str = f"{target_hex_ip}:{target_hex_port}"

        for net_file in ["/proc/net/tcp", "/proc/net/tcp6"]:
            if not os.path.exists(net_file): continue
            with open(net_file, "r") as f:
                lines = f.readlines()[1:]
                for line in lines:
                    parts = line.split()
                    rem_address = parts[2]
                    if rem_address == target_str:
                        return parts[9] # L'inode è alla colonna 10
        return None

    def _resolve_fd_links(self, pid):
        fd_dir = f"/proc/{pid}/fd"
        if not os.path.isdir(fd_dir): return []
        try:
            entries = os.listdir(fd_dir)
        except (PermissionError, FileNotFoundError, ProcessLookupError, OSError):
            return []
        inodes = []
        for fd in entries:
            try:
                link = os.readlink(os.path.join(fd_dir, fd))
                if link.startswith("socket:["):
                    inodes.append(link.replace("socket:[", "").replace("]", ""))
            except: continue
        return inodes

    def get_process_by_inode(self, inode):
        if not inode: return None
        for pid in os.listdir("/proc"):
            if not pid.isdigit(): continue
            if inode in self._resolve_fd_links(pid):
                try:
                    exe = os.readlink(f"/proc/{pid}/exe")
                    with open(f"/proc/{pid}/cmdline", "r") as f:
                        cmdline = f.read().replace("\x00", " ").strip()
                    user = pwd.getpwuid(os.stat(f"/proc/{pid}").st_uid).pw_name
                    return {"pid": int(pid), "exe": exe, "cmdline": cmdline, "user": user}
                except: continue
        return None
