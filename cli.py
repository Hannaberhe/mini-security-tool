import argparse
import sys

RISKY_PORTS = {
    "21": {"service": "FTP", "fix": "Disable FTP, use SFTP instead."},
    "23": {"service": "Telnet", "fix": "Disable Telnet, use SSH instead."},
    "445": {"service": "SMB", "fix": "Block SMB from the internet and keep systems patched."},
    "1433": {"service": "MSSQL", "fix": "Do not expose the database to the internet. Allow only trusted hosts."},
    "3306": {"service": "MySQL", "fix": "Do not expose the database to the internet. Allow only trusted hosts."},
    "3389": {"service": "RDP", "fix": "Close RDP to the internet, use VPN instead."},
    "5900": {"service": "VNC", "fix": "Close VNC to the internet, use a VPN or SSH tunnel instead."},
    "6379": {"service": "Redis", "fix": "Bind Redis to localhost and require a password."},
    "27017": {"service": "MongoDB", "fix": "Turn on authentication and do not expose it to the internet."},
}

SEVERITY = {
    "3389": "High",
    "23": "High",
    "445": "High",
    "6379": "High",
    "27017": "High",
    "21": "Medium",
    "1433": "Medium",
    "3306": "Medium",
    "5900": "Medium",
}


def load_data(path):
    with open(path) as f:
        return f.readlines()


def find_risky_ports(lines):
    found = []
    for line in lines:
        if "open_ports" in line:
            ports = line.split(":")[1].strip().split(",")
            for p in ports:
                if p in RISKY_PORTS:
                    found.append(p)
    return found


def service_name(port):
    return RISKY_PORTS.get(port, {}).get("service", "Unknown")


def suggest_fix(port):
    return RISKY_PORTS.get(port, {}).get("fix", "No known fix.")


def severity(port):
    return SEVERITY.get(port, "Low")


def format_finding(port):
    return f"[{severity(port)}] Port {port} ({service_name(port)}): {suggest_fix(port)}"


def main():
    parser = argparse.ArgumentParser(
        description="Find risky open ports and suggest fixes."
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="scan/sample_data.txt",
        help="path to the scan data file (default: scan/sample_data.txt)",
    )
    parser.add_argument(
        "-o", "--output",
        default="report.txt",
        help="path for the report file (default: report.txt)",
    )
    args = parser.parse_args()

    try:
        data = load_data(args.input)
    except FileNotFoundError:
        print(f"Error: file not found: {args.input}")
        return 1

    risky = find_risky_ports(data)
    print("Risky ports found:", risky)
    for port in risky:
        print(format_finding(port))

    with open(args.output, "w") as f:
        for port in risky:
            f.write(format_finding(port) + "\n")

    print(f"Report saved to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
