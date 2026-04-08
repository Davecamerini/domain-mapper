#!/usr/bin/env python3
"""
Domain Mapper - Comprehensive Pentesting Tool
Maps a domain as completely as possible with verbose output and progress bars
"""

import argparse
import socket
import ssl
import dns.resolver
import dns.reversename
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import whois
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
import json
import sys
from typing import Dict, List, Optional, Any, Tuple, Callable
from urllib.parse import urlparse
import time
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.text import Text
import re

class DomainMapper:
    def __init__(self, domain: str, verbose: bool = True, threads: int = 50, progress_callback: Optional[Callable[[str], None]] = None):
        self.domain = domain.strip().lower()
        self.verbose = verbose
        self.threads = threads
        self.progress_callback = progress_callback
        self.console = Console()
        self.results = {
            'domain': self.domain,
            'timestamp': datetime.now().isoformat(),
            'dns_records': {},
            'subdomains': [],
            'ports': {},
            'ssl_info': {},
            'http_headers': {},
            'technology_stack': {},
            'whois_info': {},
            'security_headers': {},
            'ip_addresses': [],
            'errors': []
        }
        
        # Common subdomain wordlist
        self.subdomain_wordlist = [
            'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk',
            'ns2', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'm', 'imap', 'test',
            'ns', 'blog', 'pop3', 'dev', 'www2', 'admin', 'forum', 'news', 'vpn',
            'ns3', 'mail2', 'new', 'mysql', 'old', 'lists', 'support', 'mobile', 'mx',
            'static', 'docs', 'beta', 'shop', 'sql', 'secure', 'demo', 'cp', 'calendar',
            'wiki', 'web', 'media', 'email', 'images', 'img', 'www1', 'intranet',
            'portal', 'video', 'sip', 'dns2', 'api', 'cdn', 'stats', 'dns1', 'ns4',
            'www3', 'dns', 'search', 'staging', 'server', 'mx1', 'chat', 'wap', 'my',
            'svn', 'mail1', 'sites', 'proxy', 'ads', 'online', 'games', 'sms', 'tech',
            'srv', 'ad', 'cs', 'smtp2', 'office', 'preview', 'ns5', 'exchange', 'app',
            'web1', 'smtp1', 'cdn2', 'api2', 'www4', 'secure2', 'web2', 'ns6', 'cdn1',
            'stage', 'vps', 'www5', 'origin', 'git', 'lab', 'monitor', 'live', 'cdn3',
            'ns7', 'www6', 'ns8', 'www7', 'ns9', 'www8', 'ns10', 'www9', 'www10'
        ]
        
        # Common ports to scan
        self.common_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
            1723, 3306, 3389, 5900, 8080, 8443, 8888, 9000, 9200, 27017, 5000
        ]

    def log(self, message: str, style: str = ""):
        """Log a message if verbose mode is enabled"""
        if self.verbose:
            if style:
                self.console.print(message, style=style)
            else:
                self.console.print(message)

    def error(self, message: str):
        """Log an error message"""
        self.results['errors'].append(message)
        self.log(f"[red]✗ {message}[/red]")

    def success(self, message: str):
        """Log a success message"""
        self.log(f"[green]✓ {message}[/green]")

    def info(self, message: str):
        """Log an info message"""
        self.log(f"[blue]ℹ {message}[/blue]")

    def get_dns_records(self) -> Dict[str, Any]:
        """Get all DNS records for the domain"""
        self.log("\n[bold cyan]DNS Enumeration[/bold cyan]")
        dns_results = {}
        
        record_types = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA', 'SRV']
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=self.console,
            disable=not self.verbose
        ) as progress:
            task = progress.add_task("Enumerating DNS records...", total=len(record_types))
            
            for record_type in record_types:
                try:
                    progress.update(task, description=f"Querying {record_type} records...")
                    answers = dns.resolver.resolve(self.domain, record_type, raise_on_no_answer=False)
                    
                    records = []
                    for rdata in answers:
                        if record_type == 'A':
                            records.append(str(rdata.address))
                            if str(rdata.address) not in self.results['ip_addresses']:
                                self.results['ip_addresses'].append(str(rdata.address))
                        elif record_type == 'AAAA':
                            records.append(str(rdata.address))
                        elif record_type == 'MX':
                            records.append({
                                'priority': rdata.preference,
                                'exchange': str(rdata.exchange)
                            })
                        elif record_type == 'TXT':
                            records.append(str(rdata))
                        elif record_type == 'NS':
                            records.append(str(rdata.target))
                        elif record_type == 'CNAME':
                            records.append(str(rdata.target))
                        elif record_type == 'SOA':
                            records.append({
                                'mname': str(rdata.mname),
                                'rname': str(rdata.rname),
                                'serial': rdata.serial,
                                'refresh': rdata.refresh,
                                'retry': rdata.retry,
                                'expire': rdata.expire,
                                'minimum': rdata.minimum
                            })
                        elif record_type == 'SRV':
                            records.append({
                                'priority': rdata.priority,
                                'weight': rdata.weight,
                                'port': rdata.port,
                                'target': str(rdata.target)
                            })
                    
                    if records:
                        dns_results[record_type] = records
                        self.success(f"Found {len(records)} {record_type} record(s)")
                    else:
                        self.info(f"No {record_type} records found")
                    
                except dns.resolver.NXDOMAIN:
                    self.error(f"Domain {self.domain} does not exist")
                except dns.resolver.NoAnswer:
                    self.info(f"No {record_type} records found")
                except Exception as e:
                    self.error(f"Error querying {record_type} records: {str(e)}")
                
                progress.advance(task)
                time.sleep(0.1)
        
        self.results['dns_records'] = dns_results
        return dns_results

    @staticmethod
    def _format_dns_record(record_type: str, record: Any) -> str:
        """Format a single DNS record for human-readable display."""
        if isinstance(record, dict):
            if record_type == 'MX':
                return f"{record.get('priority', '')}  {record.get('exchange', '')}".strip()
            if record_type == 'SOA':
                return (
                    f"mname: {record.get('mname', '')}, rname: {record.get('rname', '')}, "
                    f"serial: {record.get('serial', '')}, refresh: {record.get('refresh', '')}, "
                    f"retry: {record.get('retry', '')}, expire: {record.get('expire', '')}, "
                    f"minimum: {record.get('minimum', '')}"
                )
            if record_type == 'SRV':
                return (
                    f"{record.get('priority', '')} {record.get('weight', '')} "
                    f"{record.get('port', '')}  {record.get('target', '')}"
                ).strip()
            return json.dumps(record)
        s = str(record).strip()
        if s.startswith('"') and s.endswith('"') and len(s) >= 2:
            s = s[1:-1]
        return s

    def enumerate_subdomains(self) -> List[str]:
        """Enumerate subdomains using wordlist"""
        self.log("\n[bold cyan]Subdomain Enumeration[/bold cyan]")
        found_subdomains = []
        
        def check_subdomain(subdomain: str) -> Optional[str]:
            """Check if a subdomain exists"""
            full_domain = f"{subdomain}.{self.domain}"
            try:
                socket.gethostbyname(full_domain)
                return full_domain
            except socket.gaierror:
                return None
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(check_subdomain, sub): sub for sub in self.subdomain_wordlist}
            
            with tqdm(total=len(self.subdomain_wordlist), desc="Enumerating subdomains", 
                     disable=not self.verbose, unit="subdomain") as pbar:
                for future in as_completed(futures):
                    result = future.result()
                    if result:
                        found_subdomains.append(result)
                        self.success(f"Found subdomain: {result}")
                    pbar.update(1)
        
        self.results['subdomains'] = found_subdomains
        return found_subdomains

    def scan_port(self, host: str, port: int, timeout: float = 1.0) -> Tuple[int, bool, Optional[str]]:
        """Scan a single port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            
            if result == 0:
                # Try to detect service
                service = self.detect_service(host, port)
                return port, True, service
            return port, False, None
        except Exception as e:
            return port, False, str(e)

    def detect_service(self, host: str, port: int) -> Optional[str]:
        """Try to detect service running on port"""
        service_map = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
            80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 3306: 'MySQL',
            3389: 'RDP', 5432: 'PostgreSQL', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt'
        }
        
        if port in service_map:
            return service_map[port]
        
        # Try banner grabbing for common ports
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((host, port))
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            if banner:
                return banner[:50]
        except:
            pass
        
        return None

    def port_scan(self, host: Optional[str] = None) -> Dict[str, Any]:
        """Scan common ports on the target"""
        if not host:
            host = self.domain
        
        self.log(f"\n[bold cyan]Port Scanning: {host}[/bold cyan]")
        
        # Resolve hostname to IP
        try:
            ip = socket.gethostbyname(host)
            self.info(f"Resolved {host} to {ip}")
        except socket.gaierror:
            self.error(f"Could not resolve {host}")
            return {}
        
        open_ports = []
        
        with ThreadPoolExecutor(max_workers=100) as executor:
            futures = {executor.submit(self.scan_port, ip, port): port for port in self.common_ports}
            
            with tqdm(total=len(self.common_ports), desc=f"Scanning ports on {host}", 
                     disable=not self.verbose, unit="port") as pbar:
                for future in as_completed(futures):
                    port, is_open, service = future.result()
                    if is_open:
                        open_ports.append({
                            'port': port,
                            'service': service or 'Unknown',
                            'state': 'open'
                        })
                        self.success(f"Port {port} is open ({service or 'Unknown'})")
                    pbar.update(1)
        
        port_results = {
            'host': host,
            'ip': ip,
            'open_ports': open_ports,
            'total_scanned': len(self.common_ports)
        }
        
        self.results['ports'][host] = port_results
        return port_results

    def get_ssl_info(self, host: Optional[str] = None, port: int = 443) -> Dict[str, Any]:
        """Get SSL/TLS certificate information"""
        if not host:
            host = self.domain
        
        self.log(f"\n[bold cyan]SSL/TLS Certificate Analysis: {host}:{port}[/bold cyan]")
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    
                    ssl_info = {
                        'subject': dict(x[0] for x in cert.get('subject', [])),
                        'issuer': dict(x[0] for x in cert.get('issuer', [])),
                        'version': cert.get('version'),
                        'serialNumber': cert.get('serialNumber'),
                        'notBefore': cert.get('notBefore'),
                        'notAfter': cert.get('notAfter'),
                        'subjectAltName': cert.get('subjectAltName', []),
                        'OCSP': cert.get('OCSP', []),
                        'caIssuers': cert.get('caIssuers', [])
                    }
                    
                    # Check certificate expiration
                    from datetime import datetime
                    not_after = datetime.strptime(ssl_info['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_until_expiry = (not_after - datetime.now()).days
                    ssl_info['days_until_expiry'] = days_until_expiry
                    
                    if days_until_expiry < 30:
                        self.error(f"Certificate expires in {days_until_expiry} days!")
                    else:
                        self.success(f"Certificate valid for {days_until_expiry} more days")
                    
                    self.results['ssl_info'][f"{host}:{port}"] = ssl_info
                    return ssl_info
                    
        except socket.timeout:
            self.error(f"Connection timeout to {host}:{port}")
        except Exception as e:
            self.error(f"Error getting SSL info: {str(e)}")
        
        return {}

    def get_http_headers(self, url: Optional[str] = None) -> Dict[str, Any]:
        """Get HTTP headers and analyze them"""
        if not url:
            url = f"https://{self.domain}"
        
        self.log(f"\n[bold cyan]HTTP Headers Analysis: {url}[/bold cyan]")
        
        try:
            session = requests.Session()
            retry_strategy = Retry(
                total=3,
                backoff_factor=1,
                status_forcelist=[429, 500, 502, 503, 504]
            )
            adapter = HTTPAdapter(max_retries=retry_strategy)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            
            response = session.get(url, timeout=10, allow_redirects=True, verify=False)
            
            headers_info = {
                'status_code': response.status_code,
                'headers': dict(response.headers),
                'server': response.headers.get('Server', 'Unknown'),
                'powered_by': response.headers.get('X-Powered-By', 'Unknown'),
                'content_type': response.headers.get('Content-Type', 'Unknown'),
                'content_length': response.headers.get('Content-Length', 'Unknown'),
                'final_url': response.url,
                'redirects': len(response.history)
            }
            
            self.success(f"Status Code: {response.status_code}")
            self.info(f"Server: {headers_info['server']}")
            if headers_info['powered_by'] != 'Unknown':
                self.info(f"Powered By: {headers_info['powered_by']}")
            
            # Check security headers
            security_headers = {
                'X-Frame-Options': response.headers.get('X-Frame-Options'),
                'X-Content-Type-Options': response.headers.get('X-Content-Type-Options'),
                'X-XSS-Protection': response.headers.get('X-XSS-Protection'),
                'Strict-Transport-Security': response.headers.get('Strict-Transport-Security'),
                'Content-Security-Policy': response.headers.get('Content-Security-Policy'),
                'Referrer-Policy': response.headers.get('Referrer-Policy'),
                'Permissions-Policy': response.headers.get('Permissions-Policy')
            }
            
            missing_security = [k for k, v in security_headers.items() if not v]
            if missing_security:
                self.error(f"Missing security headers: {', '.join(missing_security)}")
            else:
                self.success("All common security headers present")
            
            self.results['http_headers'][url] = headers_info
            self.results['security_headers'][url] = security_headers
            
            return headers_info
            
        except requests.exceptions.SSLError:
            # Try HTTP if HTTPS fails
            if url.startswith('https://'):
                return self.get_http_headers(url.replace('https://', 'http://'))
            self.error("SSL Error")
        except requests.exceptions.Timeout:
            self.error("Request timeout")
        except requests.exceptions.ConnectionError:
            self.error("Connection error")
        except Exception as e:
            self.error(f"Error getting HTTP headers: {str(e)}")
        
        return {}

    def detect_technology_stack(self, url: Optional[str] = None) -> Dict[str, Any]:
        """Detect technology stack (CMS, frameworks, etc.)"""
        if not url:
            url = f"https://{self.domain}"
        
        self.log(f"\n[bold cyan]Technology Stack Detection: {url}[/bold cyan]")
        
        tech_stack = {
            'cms': None,
            'framework': None,
            'waf': None,
            'cdn': None,
            'server': None,
            'languages': []
        }
        
        try:
            session = requests.Session()
            response = session.get(url, timeout=10, verify=False, allow_redirects=True)
            
            # Check headers for technology indicators
            headers = response.headers
            
            # WAF Detection
            waf_indicators = {
                'Cloudflare': ['cf-ray', 'cf-request-id'],
                'CloudFront': ['x-amz-cf-id'],
                'Incapsula': ['x-iinfo'],
                'Akamai': ['x-akamai-transformed'],
                'Sucuri': ['x-sucuri-id'],
                'Barracuda': ['barracuda'],
                'F5': ['x-f5-new-claim']
            }
            
            for waf, indicators in waf_indicators.items():
                if any(ind in headers for ind in indicators):
                    tech_stack['waf'] = waf
                    self.success(f"WAF detected: {waf}")
                    break
            
            # CMS Detection
            cms_indicators = {
                'WordPress': ['wp-content', 'wp-includes', 'wp-json'],
                'Joomla': ['joomla', 'option=com_'],
                'Drupal': ['drupal', 'sites/all'],
                'Magento': ['magento', 'skin/frontend'],
                'Shopify': ['cdn.shopify.com', 'shopify-theme']
            }
            
            content = response.text.lower()
            for cms, indicators in cms_indicators.items():
                if any(ind in content or ind in url.lower() for ind in indicators):
                    tech_stack['cms'] = cms
                    self.success(f"CMS detected: {cms}")
                    break
            
            # Framework Detection
            framework_indicators = {
                'React': ['react', 'react-dom'],
                'Vue.js': ['vue.js', '__vue__'],
                'Angular': ['angular', 'ng-'],
                'Laravel': ['laravel_session', 'laravel'],
                'Django': ['csrftoken', 'django'],
                'Ruby on Rails': ['rails', '_rails_session']
            }
            
            for framework, indicators in framework_indicators.items():
                if any(ind in content or ind in headers.get('X-Powered-By', '').lower() for ind in indicators):
                    tech_stack['framework'] = framework
                    self.success(f"Framework detected: {framework}")
                    break
            
            # Server Detection
            server = headers.get('Server', '')
            if server:
                tech_stack['server'] = server
                self.info(f"Server: {server}")
            
            # CDN Detection
            cdn_indicators = {
                'Cloudflare': ['cf-ray'],
                'CloudFront': ['x-amz-cf-id'],
                'Fastly': ['fastly'],
                'MaxCDN': ['netdna'],
                'KeyCDN': ['keycdn']
            }
            
            for cdn, indicators in cdn_indicators.items():
                if any(ind in headers for ind in indicators):
                    tech_stack['cdn'] = cdn
                    self.info(f"CDN detected: {cdn}")
                    break
            
            self.results['technology_stack'][url] = tech_stack
            return tech_stack
            
        except Exception as e:
            self.error(f"Error detecting technology stack: {str(e)}")
        
        return tech_stack

    def get_whois_info(self) -> Dict[str, Any]:
        """Get WHOIS information"""
        self.log("\n[bold cyan]WHOIS Information[/bold cyan]")
        
        try:
            w = whois.whois(self.domain)
            
            # Normalize name_servers to always be a list
            name_servers = w.name_servers
            if name_servers:
                if isinstance(name_servers, str):
                    # If it's a string, split by comma or newline and clean up
                    name_servers = [ns.strip() for ns in re.split(r'[,\n]+', name_servers) if ns.strip()]
                elif not isinstance(name_servers, list):
                    # Convert other iterables to list
                    name_servers = list(name_servers) if name_servers else []
            else:
                name_servers = []
            
            whois_info = {
                'domain_name': w.domain_name,
                'registrar': w.registrar,
                'whois_server': w.whois_server,
                'referral_url': w.referral_url,
                'updated_date': str(w.updated_date) if w.updated_date else None,
                'creation_date': str(w.creation_date) if w.creation_date else None,
                'expiration_date': str(w.expiration_date) if w.expiration_date else None,
                'name_servers': name_servers,
                'status': w.status,
                'emails': w.emails,
                'dnssec': w.dnssec,
                'org': w.org,
                'country': w.country
            }
            
            if whois_info['creation_date']:
                self.success(f"Domain created: {whois_info['creation_date']}")
            if whois_info['expiration_date']:
                self.success(f"Domain expires: {whois_info['expiration_date']}")
            if whois_info['registrar']:
                self.info(f"Registrar: {whois_info['registrar']}")
            if whois_info['status']:
                status_display = whois_info['status'] if isinstance(whois_info['status'], str) else ', '.join(whois_info['status'])
                self.info(f"Domain status: {status_display}")
            
            self.results['whois_info'] = whois_info
            return whois_info
            
        except Exception as e:
            self.error(f"Error getting WHOIS info: {str(e)}")
            return {}

    def _progress(self, message: str) -> None:
        """Send a plain-text progress message to the callback (e.g. for GUI)."""
        if self.progress_callback:
            self.progress_callback(message)

    def map_domain(self) -> Dict[str, Any]:
        """Perform complete domain mapping"""
        self.console.print(Panel.fit(
            f"[bold cyan]Domain Mapper[/bold cyan]\n"
            f"Target: [bold]{self.domain}[/bold]\n"
            f"Threads: {self.threads}\n"
            f"Verbose: {self.verbose}",
            border_style="cyan"
        ))
        
        start_time = time.time()
        
        # 1. DNS Records
        self._progress("DNS Enumeration...")
        self.get_dns_records()
        self._progress("DNS Enumeration done")
        
        # 2. WHOIS
        self._progress("WHOIS Information...")
        self.get_whois_info()
        self._progress("WHOIS Information done")
        
        # 3. Subdomain Enumeration
        self._progress("Subdomain Enumeration...")
        self.enumerate_subdomains()
        n_sub = len(self.results['subdomains'])
        self._progress(f"Subdomain Enumeration done ({n_sub} found)")
        
        # 4. Port Scanning (main domain)
        self._progress(f"Port Scanning: {self.domain}...")
        self.port_scan()
        n_ports = len(self.results['ports'].get(self.domain, {}).get('open_ports', []))
        self._progress(f"Port Scanning: {self.domain} done ({n_ports} open)")
        
        # 5. SSL/TLS Certificate
        self._progress("SSL/TLS Certificate Analysis...")
        try:
            self.get_ssl_info()
        except:
            pass
        self._progress("SSL/TLS Certificate Analysis done")
        
        # 6. HTTP Headers
        self._progress("HTTP Headers Analysis...")
        for protocol in ['https', 'http']:
            try:
                self.get_http_headers(f"{protocol}://{self.domain}")
                break
            except:
                continue
        self._progress("HTTP Headers Analysis done")
        
        # 7. Technology Stack Detection
        self._progress("Technology Stack Detection...")
        for protocol in ['https', 'http']:
            try:
                self.detect_technology_stack(f"{protocol}://{self.domain}")
                break
            except:
                continue
        self._progress("Technology Stack Detection done")
        
        # 8. Port scan found subdomains
        if self.results['subdomains']:
            self._progress("Scanning Subdomain Ports...")
            self.log("\n[bold cyan]Scanning Subdomain Ports[/bold cyan]")
            for subdomain in self.results['subdomains'][:5]:  # Limit to first 5
                self._progress(f"  Port scan: {subdomain}...")
                self.port_scan(subdomain)
            self._progress("Scanning Subdomain Ports done")
        
        elapsed_time = time.time() - start_time
        
        self.results['scan_duration'] = f"{elapsed_time:.2f} seconds"
        self.results['summary'] = {
            'total_subdomains': len(self.results['subdomains']),
            'total_ip_addresses': len(self.results['ip_addresses']),
            'total_open_ports': sum(len(ports.get('open_ports', [])) for ports in self.results['ports'].values()),
            'total_errors': len(self.results['errors'])
        }
        
        return self.results

    def print_summary(self):
        """Print a summary table of findings"""
        summary = self.results.get('summary', {})
        
        table = Table(title="Domain Mapping Summary", show_header=True, header_style="bold cyan")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="green")
        
        table.add_row("Domain", self.domain)
        domain_status = self.results.get('whois_info', {}).get('status')
        if domain_status is not None:
            status_str = domain_status if isinstance(domain_status, str) else ', '.join(domain_status)
            table.add_row("Domain Status", status_str)
        table.add_row("Subdomains Found", str(summary.get('total_subdomains', 0)))
        table.add_row("IP Addresses", str(summary.get('total_ip_addresses', 0)))
        table.add_row("Open Ports", str(summary.get('total_open_ports', 0)))
        table.add_row("Errors", str(summary.get('total_errors', 0)))
        table.add_row("Scan Duration", self.results.get('scan_duration', 'N/A'))
        
        self.console.print("\n")
        self.console.print(table)

    def format_human_readable(self) -> str:
        """Format results as human-readable text"""
        output = []
        output.append("=" * 80)
        output.append(f"DOMAIN MAPPING REPORT - {self.domain.upper()}")
        output.append("=" * 80)
        output.append(f"Scan Date: {self.results.get('timestamp', 'N/A')}")
        output.append(f"Scan Duration: {self.results.get('scan_duration', 'N/A')}")
        output.append("")
        
        # Summary
        summary = self.results.get('summary', {})
        output.append("SUMMARY")
        output.append("-" * 80)
        output.append(f"Domain: {self.domain}")
        whois_status = self.results.get('whois_info', {}).get('status')
        if whois_status is not None:
            status_str = whois_status if isinstance(whois_status, str) else ', '.join(whois_status)
            output.append(f"Domain Status: {status_str}")
        output.append(f"Subdomains Found: {summary.get('total_subdomains', 0)}")
        output.append(f"IP Addresses: {summary.get('total_ip_addresses', 0)}")
        output.append(f"Open Ports: {summary.get('total_open_ports', 0)}")
        output.append(f"Errors: {summary.get('total_errors', 0)}")
        output.append("")
        
        # DNS Records
        dns_records = self.results.get('dns_records', {})
        if dns_records:
            output.append("DNS RECORDS")
            output.append("-" * 80)
            for record_type, records in dns_records.items():
                if records:
                    output.append(f"\n{record_type} Records:")
                    for record in records:
                        output.append(f"  - {self._format_dns_record(record_type, record)}")
            output.append("")
        
        # Subdomains
        subdomains = self.results.get('subdomains', [])
        if subdomains:
            output.append("SUBDOMAINS")
            output.append("-" * 80)
            for subdomain in subdomains:
                output.append(f"  - {subdomain}")
            output.append("")
        
        # IP Addresses
        ip_addresses = self.results.get('ip_addresses', [])
        if ip_addresses:
            output.append("IP ADDRESSES")
            output.append("-" * 80)
            for ip in ip_addresses:
                output.append(f"  - {ip}")
            output.append("")
        
        # Ports
        ports = self.results.get('ports', {})
        if ports:
            output.append("PORT SCAN RESULTS")
            output.append("-" * 80)
            for host, port_data in ports.items():
                output.append(f"\n{host} ({port_data.get('ip', 'N/A')}):")
                open_ports = port_data.get('open_ports', [])
                if open_ports:
                    for port_info in open_ports:
                        output.append(f"  - Port {port_info['port']}: {port_info.get('service', 'Unknown')} (OPEN)")
                else:
                    output.append("  No open ports found")
            output.append("")
        
        # SSL Info
        ssl_info = self.results.get('ssl_info', {})
        if ssl_info:
            output.append("SSL/TLS CERTIFICATE INFORMATION")
            output.append("-" * 80)
            for host_port, cert_info in ssl_info.items():
                output.append(f"\n{host_port}:")
                output.append(f"  Subject: {cert_info.get('subject', {}).get('commonName', 'N/A')}")
                output.append(f"  Issuer: {cert_info.get('issuer', {}).get('organizationName', 'N/A')}")
                output.append(f"  Valid From: {cert_info.get('notBefore', 'N/A')}")
                output.append(f"  Valid Until: {cert_info.get('notAfter', 'N/A')}")
                output.append(f"  Days Until Expiry: {cert_info.get('days_until_expiry', 'N/A')}")
            output.append("")
        
        # HTTP Headers
        http_headers = self.results.get('http_headers', {})
        if http_headers:
            output.append("HTTP HEADERS")
            output.append("-" * 80)
            for url, header_info in http_headers.items():
                output.append(f"\n{url}:")
                output.append(f"  Status Code: {header_info.get('status_code', 'N/A')}")
                output.append(f"  Server: {header_info.get('server', 'N/A')}")
                output.append(f"  Powered By: {header_info.get('powered_by', 'N/A')}")
                output.append(f"  Content Type: {header_info.get('content_type', 'N/A')}")
            output.append("")
        
        # Technology Stack
        tech_stack = self.results.get('technology_stack', {})
        if tech_stack:
            output.append("TECHNOLOGY STACK")
            output.append("-" * 80)
            for url, tech_info in tech_stack.items():
                output.append(f"\n{url}:")
                if tech_info.get('cms'):
                    output.append(f"  CMS: {tech_info['cms']}")
                if tech_info.get('framework'):
                    output.append(f"  Framework: {tech_info['framework']}")
                if tech_info.get('waf'):
                    output.append(f"  WAF: {tech_info['waf']}")
                if tech_info.get('cdn'):
                    output.append(f"  CDN: {tech_info['cdn']}")
                if tech_info.get('server'):
                    output.append(f"  Server: {tech_info['server']}")
            output.append("")
        
        # WHOIS
        whois_info = self.results.get('whois_info', {})
        if whois_info and whois_info.get('domain_name'):
            output.append("WHOIS INFORMATION")
            output.append("-" * 80)
            output.append(f"Domain: {whois_info.get('domain_name', 'N/A')}")
            status = whois_info.get('status')
            if status is not None:
                status_str = status if isinstance(status, str) else ', '.join(status)
                output.append(f"Domain Status: {status_str}")
            output.append(f"Registrar: {whois_info.get('registrar', 'N/A')}")
            output.append(f"Creation Date: {whois_info.get('creation_date', 'N/A')}")
            output.append(f"Expiration Date: {whois_info.get('expiration_date', 'N/A')}")
            name_servers = whois_info.get('name_servers')
            if name_servers:
                output.append("Name Servers:")
                # Ensure name_servers is a list
                if isinstance(name_servers, str):
                    ns_list = [ns.strip() for ns in re.split(r'[,\n]+', name_servers) if ns.strip()]
                elif isinstance(name_servers, list):
                    ns_list = name_servers
                else:
                    ns_list = list(name_servers) if name_servers else []
                for ns in ns_list:
                    output.append(f"  - {ns}")
            output.append("")
        
        # Errors
        errors = self.results.get('errors', [])
        if errors:
            output.append("ERRORS")
            output.append("-" * 80)
            for error in errors:
                output.append(f"  - {error}")
            output.append("")
        
        output.append("=" * 80)
        return "\n".join(output)

    def format_markdown(self) -> str:
        """Format results as Markdown"""
        output = []
        output.append(f"# Domain Mapping Report: {self.domain}")
        output.append("")
        output.append(f"**Scan Date:** {self.results.get('timestamp', 'N/A')}  ")
        output.append(f"**Scan Duration:** {self.results.get('scan_duration', 'N/A')}  ")
        output.append("")
        
        # Summary
        summary = self.results.get('summary', {})
        output.append("## Summary")
        output.append("")
        output.append("| Metric | Value |")
        output.append("|--------|-------|")
        output.append(f"| Domain | {self.domain} |")
        whois_status = self.results.get('whois_info', {}).get('status')
        if whois_status is not None:
            status_str = whois_status if isinstance(whois_status, str) else ', '.join(whois_status)
            output.append(f"| Domain Status | {status_str} |")
        output.append(f"| Subdomains Found | {summary.get('total_subdomains', 0)} |")
        output.append(f"| IP Addresses | {summary.get('total_ip_addresses', 0)} |")
        output.append(f"| Open Ports | {summary.get('total_open_ports', 0)} |")
        output.append(f"| Errors | {summary.get('total_errors', 0)} |")
        output.append("")
        
        # DNS Records
        dns_records = self.results.get('dns_records', {})
        if dns_records:
            output.append("## DNS Records")
            output.append("")
            for record_type, records in dns_records.items():
                if records:
                    output.append(f"### {record_type} Records")
                    output.append("")
                    for record in records:
                        output.append(f"- `{self._format_dns_record(record_type, record)}`")
                    output.append("")
        
        # Subdomains
        subdomains = self.results.get('subdomains', [])
        if subdomains:
            output.append("## Subdomains")
            output.append("")
            for subdomain in subdomains:
                output.append(f"- `{subdomain}`")
            output.append("")
        
        # IP Addresses
        ip_addresses = self.results.get('ip_addresses', [])
        if ip_addresses:
            output.append("## IP Addresses")
            output.append("")
            for ip in ip_addresses:
                output.append(f"- `{ip}`")
            output.append("")
        
        # Ports
        ports = self.results.get('ports', {})
        if ports:
            output.append("## Port Scan Results")
            output.append("")
            for host, port_data in ports.items():
                output.append(f"### {host} ({port_data.get('ip', 'N/A')})")
                output.append("")
                open_ports = port_data.get('open_ports', [])
                if open_ports:
                    output.append("| Port | Service | Status |")
                    output.append("|------|---------|--------|")
                    for port_info in open_ports:
                        output.append(f"| {port_info['port']} | {port_info.get('service', 'Unknown')} | OPEN |")
                else:
                    output.append("No open ports found.")
                output.append("")
        
        # SSL Info
        ssl_info = self.results.get('ssl_info', {})
        if ssl_info:
            output.append("## SSL/TLS Certificate Information")
            output.append("")
            for host_port, cert_info in ssl_info.items():
                output.append(f"### {host_port}")
                output.append("")
                output.append(f"- **Subject:** {cert_info.get('subject', {}).get('commonName', 'N/A')}")
                output.append(f"- **Issuer:** {cert_info.get('issuer', {}).get('organizationName', 'N/A')}")
                output.append(f"- **Valid From:** {cert_info.get('notBefore', 'N/A')}")
                output.append(f"- **Valid Until:** {cert_info.get('notAfter', 'N/A')}")
                output.append(f"- **Days Until Expiry:** {cert_info.get('days_until_expiry', 'N/A')}")
                output.append("")
        
        # HTTP Headers
        http_headers = self.results.get('http_headers', {})
        if http_headers:
            output.append("## HTTP Headers")
            output.append("")
            for url, header_info in http_headers.items():
                output.append(f"### {url}")
                output.append("")
                output.append(f"- **Status Code:** {header_info.get('status_code', 'N/A')}")
                output.append(f"- **Server:** {header_info.get('server', 'N/A')}")
                output.append(f"- **Powered By:** {header_info.get('powered_by', 'N/A')}")
                output.append(f"- **Content Type:** {header_info.get('content_type', 'N/A')}")
                output.append("")
        
        # Technology Stack
        tech_stack = self.results.get('technology_stack', {})
        if tech_stack:
            output.append("## Technology Stack")
            output.append("")
            for url, tech_info in tech_stack.items():
                output.append(f"### {url}")
                output.append("")
                if tech_info.get('cms'):
                    output.append(f"- **CMS:** {tech_info['cms']}")
                if tech_info.get('framework'):
                    output.append(f"- **Framework:** {tech_info['framework']}")
                if tech_info.get('waf'):
                    output.append(f"- **WAF:** {tech_info['waf']}")
                if tech_info.get('cdn'):
                    output.append(f"- **CDN:** {tech_info['cdn']}")
                if tech_info.get('server'):
                    output.append(f"- **Server:** {tech_info['server']}")
                output.append("")
        
        # WHOIS
        whois_info = self.results.get('whois_info', {})
        if whois_info and whois_info.get('domain_name'):
            output.append("## WHOIS Information")
            output.append("")
            output.append(f"- **Domain:** {whois_info.get('domain_name', 'N/A')}")
            status = whois_info.get('status')
            if status is not None:
                status_str = status if isinstance(status, str) else ', '.join(status)
                output.append(f"- **Domain Status:** {status_str}")
            output.append(f"- **Registrar:** {whois_info.get('registrar', 'N/A')}")
            output.append(f"- **Creation Date:** {whois_info.get('creation_date', 'N/A')}")
            output.append(f"- **Expiration Date:** {whois_info.get('expiration_date', 'N/A')}")
            name_servers = whois_info.get('name_servers')
            if name_servers:
                output.append("")
                output.append("**Name Servers:**")
                # Ensure name_servers is a list
                if isinstance(name_servers, str):
                    ns_list = [ns.strip() for ns in re.split(r'[,\n]+', name_servers) if ns.strip()]
                elif isinstance(name_servers, list):
                    ns_list = name_servers
                else:
                    ns_list = list(name_servers) if name_servers else []
                for ns in ns_list:
                    output.append(f"- `{ns}`")
            output.append("")
        
        # Errors
        errors = self.results.get('errors', [])
        if errors:
            output.append("## Errors")
            output.append("")
            for error in errors:
                output.append(f"- ⚠️ {error}")
            output.append("")
        
        return "\n".join(output)

    def save_results(self, filename: str):
        """Save results to Markdown file"""
        # Ensure .md extension
        if not filename.endswith('.md'):
            filename = filename.rsplit('.', 1)[0] + '.md' if '.' in filename else filename + '.md'
        
        markdown_content = self.format_markdown()
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(markdown_content)
        self.success(f"Results saved to {filename}")


class URLScanner:
    def __init__(self, domain: str, verbose: bool = True, threads: int = 50, progress_callback: Optional[Callable[[str], None]] = None):
        self.domain = domain.strip().lower()
        self.verbose = verbose
        self.threads = threads
        self.progress_callback = progress_callback
        self.console = Console()
        self.base_urls = []
        self.accessible_urls = []
        self.results = {
            'domain': self.domain,
            'timestamp': datetime.now().isoformat(),
            'accessible_urls': [],
            'status_codes': {},
            'errors': []
        }
        
        # Common directories and files to check
        self.common_paths = [
            # Common files
            'robots.txt', 'sitemap.xml', 'sitemap.txt', 'sitemap_index.xml',
            '.well-known/security.txt', '.well-known/robots.txt',
            'crossdomain.xml', 'clientaccesspolicy.xml', 'favicon.ico',
            'humans.txt', 'security.txt', 'README.md', 'LICENSE',
            
            # Admin and management
            'admin', 'administrator', 'wp-admin', 'wp-login.php',
            'admin.php', 'admin.html', 'admin/index.php', 'admin/login',
            'administrator/login', 'management', 'manage',
            
            # API endpoints
            'api', 'api/v1', 'api/v2', 'api/v3', 'api/docs', 'api/swagger',
            'rest', 'rest/api', 'graphql', 'graphql/v1',
            
            # Login and authentication
            'login', 'signin', 'sign-in', 'auth', 'authentication',
            'signup', 'register', 'registration', 'account',
            'dashboard', 'panel', 'control-panel',
            
            # Common directories
            'assets', 'static', 'public', 'private', 'internal',
            'backup', 'backups', 'old', 'test', 'testing', 'dev', 'development',
            'staging', 'stage', 'prod', 'production',
            
            # Configuration and sensitive files
            '.env', '.git', '.svn', '.hg', 'config.php', 'config.json',
            'config.xml', 'configuration', 'settings', 'config',
            '.htaccess', 'web.config', 'phpinfo.php',
            
            # Documentation
            'docs', 'documentation', 'doc', 'help', 'support',
            'wiki', 'guide', 'manual',
            
            # Common CMS paths
            'wp-content', 'wp-includes', 'wp-json', 'xmlrpc.php',
            'joomla', 'administrator', 'components', 'modules',
            'drupal', 'sites/all', 'sites/default',
            'magento', 'skin/frontend',
            
            # Other common paths
            'cgi-bin', 'cgi', 'scripts', 'includes', 'lib', 'library',
            'vendor', 'node_modules', 'bower_components',
            'uploads', 'files', 'images', 'img', 'media', 'content',
            'cache', 'tmp', 'temp', 'logs', 'log'
        ]

    def log(self, message: str, style: str = ""):
        """Log a message if verbose mode is enabled"""
        if self.verbose:
            if style:
                self.console.print(message, style=style)
            else:
                self.console.print(message)

    def error(self, message: str):
        """Log an error message"""
        self.results['errors'].append(message)
        self.log(f"[red]✗ {message}[/red]")

    def success(self, message: str):
        """Log a success message"""
        self.log(f"[green]✓ {message}[/green]")

    def info(self, message: str):
        """Log an info message"""
        self.log(f"[blue]ℹ {message}[/blue]")

    def check_url(self, url: str) -> Optional[Dict[str, Any]]:
        """Check if a URL is accessible"""
        try:
            session = requests.Session()
            session.max_redirects = 5
            
            # Try HTTPS first, then HTTP
            for protocol in ['https', 'http']:
                test_url = f"{protocol}://{self.domain}/{url}".rstrip('/')
                try:
                    response = session.get(
                        test_url,
                        timeout=5,
                        allow_redirects=True,
                        verify=False,
                        headers={
                            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                        }
                    )
                    
                    # Consider 2xx, 3xx, and 401/403 as accessible
                    if response.status_code in [200, 201, 202, 204, 301, 302, 303, 307, 308, 401, 403]:
                        return {
                            'url': test_url,
                            'status_code': response.status_code,
                            'content_length': len(response.content),
                            'content_type': response.headers.get('Content-Type', 'Unknown'),
                            'server': response.headers.get('Server', 'Unknown'),
                            'final_url': response.url if response.url != test_url else None
                        }
                except requests.exceptions.SSLError:
                    continue
                except requests.exceptions.Timeout:
                    continue
                except requests.exceptions.ConnectionError:
                    continue
                except Exception:
                    continue
            
            return None
            
        except Exception as e:
            return None

    def _progress(self, message: str) -> None:
        """Send a plain-text progress message to the callback (e.g. for GUI)."""
        if self.progress_callback:
            self.progress_callback(message)

    def scan_urls(self) -> Dict[str, Any]:
        """Scan for accessible URLs in the root domain"""
        self.console.print(Panel.fit(
            f"[bold cyan]URL Scanner[/bold cyan]\n"
            f"Target: [bold]{self.domain}[/bold]\n"
            f"Paths to check: {len(self.common_paths)}\n"
            f"Threads: {self.threads}\n"
            f"Verbose: {self.verbose}",
            border_style="cyan"
        ))
        
        start_time = time.time()
        self._progress("Scanning for accessible URLs...")
        self.log("\n[bold cyan]Scanning for Accessible URLs[/bold cyan]")
        
        # Determine base URL (try HTTPS first, then HTTP)
        base_url = None
        for protocol in ['https', 'http']:
            try:
                test_url = f"{protocol}://{self.domain}"
                response = requests.get(test_url, timeout=5, verify=False, allow_redirects=False)
                base_url = protocol
                self.success(f"Base URL accessible: {test_url} (Status: {response.status_code})")
                break
            except:
                continue
        
        if not base_url:
            self.error(f"Could not establish connection to {self.domain}")
            return self.results
        
        accessible = []
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.check_url, path): path for path in self.common_paths}
            
            with tqdm(total=len(self.common_paths), desc="Scanning URLs", 
                     disable=not self.verbose, unit="url") as pbar:
                for future in as_completed(futures):
                    result = future.result()
                    if result:
                        accessible.append(result)
                        status_color = {
                            200: "green", 201: "green", 202: "green", 204: "green",
                            301: "yellow", 302: "yellow", 303: "yellow", 307: "yellow", 308: "yellow",
                            401: "red", 403: "red"
                        }.get(result['status_code'], "white")
                        
                        status_emoji = "✓" if result['status_code'] < 400 else "⚠"
                        self.log(
                            f"[{status_color}]{status_emoji} {result['url']} - Status: {result['status_code']} "
                            f"({result['content_length']} bytes)[/{status_color}]"
                        )
                    pbar.update(1)
        
        # Sort by status code
        accessible.sort(key=lambda x: x['status_code'])
        
        self.results['accessible_urls'] = accessible
        
        # Group by status code
        status_groups = {}
        for url_info in accessible:
            status = url_info['status_code']
            if status not in status_groups:
                status_groups[status] = []
            status_groups[status].append(url_info['url'])
        
        self.results['status_codes'] = status_groups
        
        elapsed_time = time.time() - start_time
        self.results['scan_duration'] = f"{elapsed_time:.2f} seconds"
        self.results['summary'] = {
            'total_accessible': len(accessible),
            'status_200': len([u for u in accessible if u['status_code'] == 200]),
            'status_3xx': len([u for u in accessible if 300 <= u['status_code'] < 400]),
            'status_4xx': len([u for u in accessible if 400 <= u['status_code'] < 500]),
            'total_checked': len(self.common_paths)
        }
        
        self._progress(f"URL scan done ({len(accessible)} accessible)")
        return self.results

    def print_summary(self):
        """Print a summary table of findings"""
        summary = self.results.get('summary', {})
        
        table = Table(title="URL Scanning Summary", show_header=True, header_style="bold cyan")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="green")
        
        table.add_row("Domain", self.domain)
        table.add_row("Total URLs Checked", str(summary.get('total_checked', 0)))
        table.add_row("Accessible URLs", str(summary.get('total_accessible', 0)))
        table.add_row("Status 200 (OK)", str(summary.get('status_200', 0)))
        table.add_row("Status 3xx (Redirects)", str(summary.get('status_3xx', 0)))
        table.add_row("Status 4xx (Auth/Forbidden)", str(summary.get('status_4xx', 0)))
        table.add_row("Scan Duration", self.results.get('scan_duration', 'N/A'))
        
        self.console.print("\n")
        self.console.print(table)
        
        # Print accessible URLs grouped by status
        if self.results.get('accessible_urls'):
            self.console.print("\n[bold cyan]Accessible URLs:[/bold cyan]")
            for url_info in self.results['accessible_urls']:
                status = url_info['status_code']
                status_color = "green" if status == 200 else "yellow" if 300 <= status < 400 else "red"
                self.console.print(
                    f"  [{status_color}][{status}][/{status_color}] {url_info['url']} "
                    f"({url_info['content_length']} bytes)"
                )

    def format_human_readable(self) -> str:
        """Format results as human-readable text"""
        output = []
        output.append("=" * 80)
        output.append(f"URL SCANNING REPORT - {self.domain.upper()}")
        output.append("=" * 80)
        output.append(f"Scan Date: {self.results.get('timestamp', 'N/A')}")
        output.append(f"Scan Duration: {self.results.get('scan_duration', 'N/A')}")
        output.append("")
        
        # Summary
        summary = self.results.get('summary', {})
        output.append("SUMMARY")
        output.append("-" * 80)
        output.append(f"Domain: {self.domain}")
        output.append(f"Total URLs Checked: {summary.get('total_checked', 0)}")
        output.append(f"Accessible URLs: {summary.get('total_accessible', 0)}")
        output.append(f"Status 200 (OK): {summary.get('status_200', 0)}")
        output.append(f"Status 3xx (Redirects): {summary.get('status_3xx', 0)}")
        output.append(f"Status 4xx (Auth/Forbidden): {summary.get('status_4xx', 0)}")
        output.append("")
        
        # Accessible URLs grouped by status
        status_groups = self.results.get('status_codes', {})
        if status_groups:
            output.append("ACCESSIBLE URLS BY STATUS CODE")
            output.append("-" * 80)
            for status_code in sorted(status_groups.keys()):
                urls = status_groups[status_code]
                output.append(f"\nStatus {status_code}:")
                for url in urls:
                    # Find full details
                    url_info = next((u for u in self.results.get('accessible_urls', []) if u['url'] == url), None)
                    if url_info:
                        output.append(f"  - {url} ({url_info.get('content_length', 0)} bytes, {url_info.get('content_type', 'Unknown')})")
                    else:
                        output.append(f"  - {url}")
            output.append("")
        
        # All accessible URLs
        accessible_urls = self.results.get('accessible_urls', [])
        if accessible_urls:
            output.append("ALL ACCESSIBLE URLS")
            output.append("-" * 80)
            for url_info in accessible_urls:
                status = url_info['status_code']
                status_label = "OK" if status == 200 else "REDIRECT" if 300 <= status < 400 else "AUTH REQUIRED"
                output.append(f"[{status}] {url_info['url']}")
                output.append(f"  Size: {url_info.get('content_length', 0)} bytes")
                output.append(f"  Content-Type: {url_info.get('content_type', 'Unknown')}")
                output.append(f"  Server: {url_info.get('server', 'Unknown')}")
                if url_info.get('final_url'):
                    output.append(f"  Final URL (after redirects): {url_info['final_url']}")
                output.append("")
        
        # Errors
        errors = self.results.get('errors', [])
        if errors:
            output.append("ERRORS")
            output.append("-" * 80)
            for error in errors:
                output.append(f"  - {error}")
            output.append("")
        
        output.append("=" * 80)
        return "\n".join(output)

    def format_markdown(self) -> str:
        """Format results as Markdown"""
        output = []
        output.append(f"# URL Scanning Report: {self.domain}")
        output.append("")
        output.append(f"**Scan Date:** {self.results.get('timestamp', 'N/A')}  ")
        output.append(f"**Scan Duration:** {self.results.get('scan_duration', 'N/A')}  ")
        output.append("")
        
        # Summary
        summary = self.results.get('summary', {})
        output.append("## Summary")
        output.append("")
        output.append("| Metric | Value |")
        output.append("|--------|-------|")
        output.append(f"| Domain | {self.domain} |")
        output.append(f"| Total URLs Checked | {summary.get('total_checked', 0)} |")
        output.append(f"| Accessible URLs | {summary.get('total_accessible', 0)} |")
        output.append(f"| Status 200 (OK) | {summary.get('status_200', 0)} |")
        output.append(f"| Status 3xx (Redirects) | {summary.get('status_3xx', 0)} |")
        output.append(f"| Status 4xx (Auth/Forbidden) | {summary.get('status_4xx', 0)} |")
        output.append("")
        
        # Accessible URLs grouped by status
        status_groups = self.results.get('status_codes', {})
        if status_groups:
            output.append("## Accessible URLs by Status Code")
            output.append("")
            for status_code in sorted(status_groups.keys()):
                urls = status_groups[status_code]
                output.append(f"### Status {status_code}")
                output.append("")
                for url in urls:
                    # Find full details
                    url_info = next((u for u in self.results.get('accessible_urls', []) if u['url'] == url), None)
                    if url_info:
                        output.append(f"- **{url}**")
                        output.append(f"  - Size: {url_info.get('content_length', 0)} bytes")
                        output.append(f"  - Content-Type: {url_info.get('content_type', 'Unknown')}")
                        output.append(f"  - Server: {url_info.get('server', 'Unknown')}")
                        if url_info.get('final_url'):
                            output.append(f"  - Final URL: {url_info['final_url']}")
                    else:
                        output.append(f"- `{url}`")
                output.append("")
        
        # All accessible URLs table
        accessible_urls = self.results.get('accessible_urls', [])
        if accessible_urls:
            output.append("## All Accessible URLs")
            output.append("")
            output.append("| Status | URL | Size | Content-Type | Server |")
            output.append("|--------|-----|------|--------------|--------|")
            for url_info in accessible_urls:
                status = url_info['status_code']
                url = url_info['url']
                size = url_info.get('content_length', 0)
                content_type = url_info.get('content_type', 'Unknown')[:30]  # Truncate long content types
                server = url_info.get('server', 'Unknown')[:30]  # Truncate long server names
                output.append(f"| {status} | `{url}` | {size} bytes | {content_type} | {server} |")
            output.append("")
        
        # Errors
        errors = self.results.get('errors', [])
        if errors:
            output.append("## Errors")
            output.append("")
            for error in errors:
                output.append(f"- ⚠️ {error}")
            output.append("")
        
        return "\n".join(output)

    def save_results(self, filename: str):
        """Save results to Markdown file"""
        # Ensure .md extension
        if not filename.endswith('.md'):
            filename = filename.rsplit('.', 1)[0] + '.md' if '.' in filename else filename + '.md'
        
        markdown_content = self.format_markdown()
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(markdown_content)
        self.success(f"Results saved to {filename}")


def show_menu(domain: str) -> int:
    """Display menu and get user choice"""
    console = Console()
    console.print("\n")
    console.print(Panel.fit(
        "[bold cyan]Domain Mapper - Pentesting Tool[/bold cyan]\n"
        f"Target Domain: [bold]{domain}[/bold]",
        border_style="cyan"
    ))
    console.print("\n[bold]Select an option:[/bold]")
    console.print("  [cyan]1[/cyan] - Run Domain Mapper (DNS, Subdomains, Ports, SSL, etc.)")
    console.print("  [cyan]2[/cyan] - Scan for Accessible URLs in Root Domain")
    console.print("  [cyan]3[/cyan] - Change Domain")
    console.print("  [cyan]4[/cyan] - Exit\n")
    
    while True:
        try:
            choice = input("Enter your choice (1-4): ").strip()
            if choice in ['1', '2', '3', '4']:
                return int(choice)
            else:
                console.print("[red]Invalid choice. Please enter 1, 2, 3, or 4.[/red]")
        except KeyboardInterrupt:
            console.print("\n[yellow]Exiting...[/yellow]")
            sys.exit(0)
        except:
            console.print("[red]Invalid input. Please enter 1, 2, 3, or 4.[/red]")


def main():
    parser = argparse.ArgumentParser(
        description='Domain Mapper - Comprehensive Pentesting Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python domain_mapper.py example.com
  python domain_mapper.py example.com -o results.json
  python domain_mapper.py example.com -t 100 --quiet
  python domain_mapper.py example.com --mode 1  # Skip menu, run domain mapper
  python domain_mapper.py example.com --mode 2  # Skip menu, scan URLs
        """
    )
    
    parser.add_argument('domain', nargs='?', help='Target domain to map')
    parser.add_argument('-o', '--output', help='Output Markdown file for results (.md)')
    parser.add_argument('-t', '--threads', type=int, default=50, help='Number of threads for scanning (default: 50)')
    parser.add_argument('-q', '--quiet', action='store_true', help='Disable verbose output')
    parser.add_argument('-m', '--mode', type=int, choices=[1, 2], help='Mode: 1=Domain Mapper, 2=URL Scanner (skips menu)')
    
    args = parser.parse_args()
    
    # Get initial domain
    current_domain = args.domain
    if not current_domain:
        current_domain = input("Enter target domain: ").strip()
        if not current_domain:
            print("Error: Domain is required")
            sys.exit(1)
    
    # If mode is specified, run once and exit (non-interactive mode)
    if args.mode:
        choice = args.mode
        if choice == 1:
            # Domain Mapper
            mapper = DomainMapper(current_domain, verbose=not args.quiet, threads=args.threads)
            results = mapper.map_domain()
            mapper.print_summary()
            
            if args.output:
                mapper.save_results(args.output)
            else:
                # Print human-readable output to stdout
                print("\n")
                print(mapper.format_human_readable())
        elif choice == 2:
            # URL Scanner
            scanner = URLScanner(current_domain, verbose=not args.quiet, threads=args.threads)
            results = scanner.scan_urls()
            scanner.print_summary()
            
            if args.output:
                scanner.save_results(args.output)
            else:
                # Print human-readable output to stdout
                print("\n")
                print(scanner.format_human_readable())
        return
    
    # Interactive loop - show menu and run until user chooses exit
    while True:
        choice = show_menu(current_domain)
        
        if choice == 3:
            # Change Domain
            new_domain = input("\nEnter new target domain: ").strip()
            if new_domain:
                current_domain = new_domain
                console = Console()
                console.print(f"\n[green]Domain changed to: {current_domain}[/green]\n")
            else:
                console = Console()
                console.print("[yellow]Domain not changed. Keeping current domain.[/yellow]\n")
            continue
        
        elif choice == 4:
            # Exit
            print("\nExiting...")
            sys.exit(0)
        
        # Run selected tool
        if choice == 1:
            # Domain Mapper
            mapper = DomainMapper(current_domain, verbose=not args.quiet, threads=args.threads)
            results = mapper.map_domain()
            mapper.print_summary()
            
            if args.output:
                mapper.save_results(args.output)
            else:
                # Print human-readable output to stdout
                print("\n")
                print(mapper.format_human_readable())
        
        elif choice == 2:
            # URL Scanner
            scanner = URLScanner(current_domain, verbose=not args.quiet, threads=args.threads)
            results = scanner.scan_urls()
            scanner.print_summary()
            
            if args.output:
                scanner.save_results(args.output)
            else:
                # Print human-readable output to stdout
                print("\n")
                print(scanner.format_human_readable())
        
        # After completing a scan, return to menu
        input("\nPress Enter to return to menu...")


if __name__ == '__main__':
    # Suppress SSL warnings
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    
    main()
