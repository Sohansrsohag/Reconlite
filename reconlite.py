#!/usr/bin/env python3
"""
ReconLite - Information Gathering Tool
Author: [Your Name]
GitHub: [Your GitHub Username]
Description: A beginner-friendly recon tool for cybersecurity students.
"""

import socket
import sys
import os
import datetime

# We try to import extra libraries — we'll install them in Step 4
try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

# ========== COLORS FOR TERMINAL ==========
class Colors:
    RED     = '\033[91m'
    GREEN   = '\033[92m'
    YELLOW  = '\033[93m'
    BLUE    = '\033[94m'
    CYAN    = '\033[96m'
    WHITE   = '\033[97m'
    BOLD    = '\033[1m'
    RESET   = '\033[0m'

# ========== BANNER (Shows when tool starts) ==========
def print_banner():
    banner = f"""
{Colors.CYAN}{Colors.BOLD}
╔══════════════════════════════════════════════════════╗
║          ██████╗ ███████╗ ██████╗ ██████╗ ███╗  ██╗ ║
║          ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗ ██║ ║
║          ██████╔╝█████╗  ██║     ██║   ██║██╔██╗██║ ║
║          ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚████║ ║
║          ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚███║ ║
║          ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚══╝ ║
║                     L I T E                         ║
╠══════════════════════════════════════════════════════╣
║  Information Gathering Tool  |  v1.0                ║
║  For Educational Use Only                           ║
╚══════════════════════════════════════════════════════╝
{Colors.RESET}"""
    print(banner)

# ========== SECTION HEADER ==========
def print_section(title):
    print(f"\n{Colors.YELLOW}{Colors.BOLD}{'='*50}{Colors.RESET}")
    print(f"{Colors.YELLOW}{Colors.BOLD}  {title}{Colors.RESET}")
    print(f"{Colors.YELLOW}{Colors.BOLD}{'='*50}{Colors.RESET}")

# ========== IP LOOKUP ==========
def get_ip_address(target):
    print_section("IP ADDRESS LOOKUP")
    try:
        ip = socket.gethostbyname(target)
        print(f"{Colors.GREEN}[+] Target     : {Colors.WHITE}{target}{Colors.RESET}")
        print(f"{Colors.GREEN}[+] IP Address : {Colors.WHITE}{ip}{Colors.RESET}")
        return ip
    except socket.gaierror as e:
        print(f"{Colors.RED}[-] Could not resolve IP for: {target}{Colors.RESET}")
        print(f"{Colors.RED}[-] Error: {e}{Colors.RESET}")
        return None

# ========== WHOIS LOOKUP ==========
def get_whois_info(target):
    print_section("WHOIS INFORMATION")
    if not WHOIS_AVAILABLE:
        print(f"{Colors.RED}[-] 'python-whois' not installed. Run: pip3 install python-whois{Colors.RESET}")
        return
    try:
        w = whois.whois(target)
        fields = {
            "Domain Name"    : w.domain_name,
            "Registrar"      : w.registrar,
            "Creation Date"  : w.creation_date,
            "Expiry Date"    : w.expiration_date,
            "Country"        : w.country,
            "Org"            : w.org,
        }
        for key, value in fields.items():
            if value:
                # Handle list values
                if isinstance(value, list):
                    value = value[0]
                print(f"{Colors.GREEN}[+] {key:<16}: {Colors.WHITE}{value}{Colors.RESET}")
    except Exception as e:
        print(f"{Colors.RED}[-] WHOIS lookup failed: {e}{Colors.RESET}")

# ========== DNS LOOKUP ==========
def get_dns_records(target):
    print_section("DNS RECORDS")
    if not DNS_AVAILABLE:
        print(f"{Colors.RED}[-] 'dnspython' not installed. Run: pip3 install dnspython{Colors.RESET}")
        return
    
    record_types = ['A', 'MX', 'NS', 'TXT', 'CNAME']
    
    for record_type in record_types:
        try:
            answers = dns.resolver.resolve(target, record_type)
            for answer in answers:
                print(f"{Colors.GREEN}[+] {record_type:<6}: {Colors.WHITE}{answer}{Colors.RESET}")
        except Exception:
            pass  # Skip record types that don't exist

# ========== PORT SCANNER ==========
def scan_ports(ip, ports=None):
    print_section("PORT SCAN")
    
    if ports is None:
        # Common ports to check
        ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 
                 445, 3306, 3389, 5432, 8080, 8443]
    
    print(f"{Colors.CYAN}[*] Scanning {ip} for open ports...{Colors.RESET}")
    print(f"{Colors.CYAN}[*] This may take a moment...{Colors.RESET}\n")
    
    open_ports = []
    
    # Port name dictionary
    port_names = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
        443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
        5432: "PostgreSQL", 8080: "HTTP-Alt", 8443: "HTTPS-Alt"
    }
    
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)  # 1 second timeout
            result = sock.connect_ex((ip, port))
            sock.close()
            
            if result == 0:
                service = port_names.get(port, "Unknown")
                print(f"{Colors.GREEN}[+] Port {port:<5} OPEN  | {service}{Colors.RESET}")
                open_ports.append(port)
            else:
                print(f"{Colors.RED}[-] Port {port:<5} CLOSED{Colors.RESET}")
        except Exception as e:
            print(f"{Colors.RED}[-] Port {port} ERROR: {e}{Colors.RESET}")
    
    print(f"\n{Colors.CYAN}[*] Scan complete. {len(open_ports)} open port(s) found.{Colors.RESET}")

# ========== SAVE RESULTS ==========
def save_results(target):
    """Option to save results to a file"""
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"recon_{target}_{timestamp}.txt"
    return filename

# ========== MAIN FUNCTION ==========
def main():
    print_banner()
    
    # Check if user gave a target
    if len(sys.argv) < 2:
        print(f"{Colors.YELLOW}[!] Usage: python3 reconlite.py <target>{Colors.RESET}")
        print(f"{Colors.YELLOW}[!] Example: python3 reconlite.py google.com{Colors.RESET}")
        print(f"{Colors.YELLOW}[!] Example: python3 reconlite.py 8.8.8.8{Colors.RESET}")
        sys.exit(1)
    
    target = sys.argv[1].strip()
    
    # Remove http:// or https:// if user accidentally added it
    target = target.replace("https://", "").replace("http://", "").strip("/")
    
    print(f"\n{Colors.CYAN}[*] Starting reconnaissance on: {Colors.BOLD}{target}{Colors.RESET}")
    print(f"{Colors.CYAN}[*] Time: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.RESET}")
    print(f"{Colors.RED}[!] For educational use only. Only scan targets you have permission to scan.{Colors.RESET}")
    
    # Run all modules
    ip = get_ip_address(target)
    get_whois_info(target)
    get_dns_records(target)
    
    if ip:
        scan_ports(ip)
    
    print(f"\n{Colors.GREEN}{Colors.BOLD}[✓] Reconnaissance complete!{Colors.RESET}\n")

# ========== ENTRY POINT ==========
if __name__ == "__main__":
    main()
