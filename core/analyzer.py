# core/analyzer.py

SERVICE_MAP = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-ALT",

    # Hosting / Advanced ports (THIS IS WHAT YOU NEED)
    2052: "HTTP Proxy (Cloudflare)",
    2053: "HTTPS Proxy (Cloudflare)",
    2082: "cPanel",
    2083: "cPanel SSL",
    2086: "WHM",
    2087: "WHM SSL",
    2095: "Webmail",
    2096: "Webmail SSL",
    8443: "HTTPS Admin Panel",
    8880: "HTTP Alternative Panel"
}

RISK_RULES = {
    "TELNET": ("HIGH", "Telnet transmits credentials in plaintext."),
    "FTP": ("MEDIUM", "FTP may allow anonymous access if misconfigured."),
    "SMTP": ("MEDIUM", "SMTP servers may allow open relay if misconfigured."),
    "HTTP": ("MEDIUM", "HTTP traffic is unencrypted and may expose data."),
    "HTTPS": ("LOW", "Encrypted web traffic."),
    "SSH": ("LOW", "Secure remote administration."),
    "DNS": ("LOW", "Standard DNS service exposure."),
    "MySQL": ("HIGH", "Database exposed to network."),
    "RDP": ("HIGH", "Remote Desktop exposed to internet.")
}


def fingerprint_banner(banner):
    banner = banner.lower()

    if "apache" in banner:
        return "Apache Web Server"
    if "nginx" in banner:
        return "Nginx Web Server"
    if "iis" in banner:
        return "Microsoft IIS"
    if "openssh" in banner:
        return "OpenSSH"
    if "cloudflare" in banner:
        return "Cloudflare Proxy"
    if "cpanel" in banner:
        return "cPanel Hosting"
    if "mysql" in banner:
        return "MySQL Database"

    return "Unknown Version"


def analyze_ports(open_ports, banners=None):

    report = []
    risk_score = 0

    if banners is None:
        banners = {}

    for port in open_ports:

        service = SERVICE_MAP.get(port, "Unknown Service")

        risk, description = RISK_RULES.get(service, ("LOW", "Unknown service exposure"))

        banner = banners.get(port, "")
        fingerprint = fingerprint_banner(banner)

        report.append({
            "port": port,
            "service": service,
            "fingerprint": fingerprint,
            "risk": risk,
            "description": description
        })

        if risk == "HIGH":
            risk_score += 3
        elif risk == "MEDIUM":
            risk_score += 2
        else:
            risk_score += 1

    if risk_score > 15:
        overall = "CRITICAL"
    elif risk_score > 10:
        overall = "HIGH"
    elif risk_score > 5:
        overall = "MEDIUM"
    else:
        overall = "LOW"

    return report, overall
