#!/usr/bin/python3
"""Forward host-only virtio sockets to the guest's local dashboard."""
import json
import select
import socket
import socketserver
import subprocess
import sys
import threading

PORT = 4040


class Dashboard(socketserver.BaseRequestHandler):
    def handle(self):
        if self.client_address[0] != self.server.host_peer:
            return
        try:
            with socket.create_connection(("127.0.0.1", 8080), timeout=4) as backend:
                self.request.settimeout(10)
                backend.settimeout(10)
                sockets = {backend: self.request, self.request: backend}
                while True:
                    readable, _, _ = select.select(list(sockets), [], [], 20)
                    if not readable:
                        return
                    for stream in readable:
                        data = stream.recv(65536)
                        if not data:
                            return
                        sockets[stream].sendall(data)
        except OSError:
            return


class HostOnly(socketserver.ThreadingTCPServer):
    address_family = socket.AF_VSOCK
    daemon_threads = True
    request_queue_size = 16
    host_peer = socket.VMADDR_CID_HOST
    listen_address = (socket.VMADDR_CID_ANY, PORT)

    def __init__(self):
        self.slots = threading.BoundedSemaphore(24)
        super().__init__(self.listen_address, Dashboard)

    def process_request(self, request, client_address):
        if self.slots.acquire(blocking=False):
            super().process_request(request, client_address)
        else:
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def qemu_management_interface(rows):
    devices = [
        row["ifname"]
        for row in rows
        if row.get("address") == "02:dc:4e:00:00:01"
        and any(
            addr.get("family") == "inet" and addr.get("local") == "10.0.2.15"
            for addr in row.get("addr_info", [])
        )
    ]
    if len(devices) != 1:
        raise RuntimeError("The QEMU management interface is unavailable or ambiguous.")
    return devices[0]


class QEMUHostOnly(HostOnly):
    address_family = socket.AF_INET
    listen_address = ("10.0.2.15", PORT)
    host_peer = "10.0.2.2"

    def server_bind(self):
        # The isolated user-mode WAN delivers connections from the Mac's
        # loopback forward. Linux can otherwise accept a WAN address on LAN.
        rows = json.loads(subprocess.check_output(
            ["/usr/sbin/ip", "-j", "address", "show"], timeout=3
        ))
        device = qemu_management_interface(rows).encode()
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device + b"\0")
        super().server_bind()


if __name__ == "__main__":
    server_type = QEMUHostOnly if sys.argv[1:] == ["qemu"] else HostOnly
    with server_type() as server:
        server.serve_forever()
