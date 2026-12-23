"""Quét cổng TCP từ phía auditor (góc nhìn "từ mạng vào").

Dùng TCP connect thuần Python: không cần quyền root, không phụ thuộc nmap,
và chỉ chạm vào các cổng trong danh sách cấu hình. Kết quả bổ sung cho
`ss -tulpn` trên máy đích: dịch vụ lắng nghe nhưng bị firewall chặn sẽ
không xuất hiện ở đây.
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Iterable


def _probe(addr: tuple, family: int, port: int, timeout: float) -> bool:
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            return s.connect_ex((addr[0], port) + tuple(addr[2:])) == 0
        except OSError:
            return False


def scan_tcp(host: str, ports: Iterable[int], timeout: float = 1.0, max_workers: int = 64) -> list[int]:
    """Trả về danh sách cổng mở. Ném OSError nếu không phân giải được tên."""
    info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    # Ưu tiên IPv4, rồi IPv6
    info.sort(key=lambda x: 0 if x[0] == socket.AF_INET else 1)
    family, _, _, _, addr = info[0]
    ports = sorted(set(ports))
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        results = list(ex.map(lambda p: (p, _probe(addr, family, p, timeout)), ports))
    return [p for p, ok in results if ok]
