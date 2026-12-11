import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed


# -----------------------------
# SINGLE PORT SCAN FUNCTION
# -----------------------------
def scan_single_port(target, port, timeout=1):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        sock.close()

        if result == 0:
            return port
    except:
        pass

    return None


# -----------------------------
# FULL PORT SCANNER
# -----------------------------
def port_scan(target, start_port=1, end_port=65535):

    open_ports = []

    with ThreadPoolExecutor(max_workers=500) as executor:

        futures = [
            executor.submit(scan_single_port, target, port)
            for port in range(start_port, end_port + 1)
        ]

        for future in as_completed(futures):
            result = future.result()

            if result:
                open_ports.append(result)

    open_ports.sort()

    return open_ports


# -----------------------------
# SERVICE BANNER GRABBER
# -----------------------------
def grab_banner(target, port):

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        sock.connect((target, port))

        # HTTP Probe
        if port in [80, 8080]:
            sock.send(b"GET / HTTP/1.1\r\nHost: %b\r\n\r\n" % target.encode())
            response = sock.recv(1024).decode(errors="ignore")
            sock.close()
            return response.split("\n")[0]

        # HTTPS Probe
        if port == 443:
            context = ssl.create_default_context()
            secure_sock = context.wrap_socket(sock, server_hostname=target)
            secure_sock.send(b"GET / HTTP/1.1\r\nHost: %b\r\n\r\n" % target.encode())
            response = secure_sock.recv(1024).decode(errors="ignore")
            secure_sock.close()
            return response.split("\n")[0]

        banner = sock.recv(1024).decode(errors="ignore")
        sock.close()

        return banner.strip()

    except:
        return ""
