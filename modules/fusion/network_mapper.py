# modules/fusion/network_mapper.py

import socket

class NetworkMapper:
    def __init__(self):
        self.proc_files = [
            "/proc/net/tcp",
            "/proc/net/tcp6",
            "/proc/net/udp",
            "/proc/net/udp6"
        ]

    def _parse_proc_file(self, path):
        results = []
        try:
            with open(path, "r") as f:
                next(f)  # skip header
                for line in f:
                    parts = line.split()
                    local_hex = parts[1]
                    remote_hex = parts[2]
                    inode = parts[9]

                    results.append({
                        "local": local_hex,
                        "remote": remote_hex,
                        "inode": inode
                    })
        except Exception:
            pass
        return results

    def _hex_to_ip_port(self, hex_pair):
        ip_hex, port_hex = hex_pair.split(":")
        port = int(port_hex, 16)

        if len(ip_hex) == 8:  # IPv4
            ip = socket.inet_ntoa(bytes.fromhex(ip_hex)[::-1])
        else:  # IPv6
            ip = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(ip_hex))

        return ip, port

    def find_inode(self, src_ip, src_port, dst_ip, dst_port):
        for path in self.proc_files:
            entries = self._parse_proc_file(path)
            for e in entries:
                try:
                    local_ip, local_port = self._hex_to_ip_port(e["local"])
                    remote_ip, remote_port = self._hex_to_ip_port(e["remote"])
                    
                    # Network mapping active
                    # print(f"CHECK: {remote_ip}:{remote_port} vs {dst_ip}:{dst_port}")

                    if remote_ip == dst_ip and remote_port == dst_port:
                        return e["inode"]
                except:
                    continue
        return None
