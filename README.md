# Domain Mapper - Comprehensive Pentesting Tool

A powerful domain mapping and reconnaissance tool that performs comprehensive analysis of a target domain with verbose output and progress bars.

## Features

### Mode 1: Domain Mapper
- **DNS Enumeration**: Queries all common DNS record types (A, AAAA, MX, TXT, NS, CNAME, SOA, SRV)
- **Subdomain Enumeration**: Discovers subdomains using an extensive wordlist
- **Port Scanning**: Scans common ports with service detection
- **SSL/TLS Analysis**: Analyzes SSL certificates including expiration dates
- **HTTP Headers Analysis**: Examines HTTP headers and security configurations
- **Technology Stack Detection**: Identifies CMS, frameworks, WAF, CDN, and server technologies
- **WHOIS Information**: Retrieves domain registration details
- **Security Headers Check**: Verifies presence of security headers

### Mode 2: URL Scanner
- **Directory/File Enumeration**: Scans for accessible directories and files
- **Common Path Discovery**: Checks for admin panels, API endpoints, config files, and more
- **Status Code Analysis**: Identifies accessible URLs with status codes (200, 3xx, 401, 403)
- **Content Analysis**: Reports content length and type for each accessible URL

### General Features
- **GUI**: Graphical interface (`domain_mapper_gui.py`) for running scans with a target, mode, and optional file save
- **Interactive Menu**: Choose between Domain Mapper, URL Scanner, change domain, or exit
- **Interactive Loop**: After each scan, return to menu for multiple scans in one session
- **Domain Management**: Change target domain from the menu without restarting
- **Verbose Output**: Detailed progress bars and status messages
- **Markdown Export**: Save results to Markdown (.md) file for documentation

## Installation

1. Clone or download this repository
2. Install required dependencies:

```bash
pip install -r requirements.txt
```

## Usage

### GUI

Launch the graphical interface (no extra dependencies; uses built-in Tkinter):

```bash
python domain_mapper_gui.py
```

- **Domain**: Enter the target domain (e.g. `example.com`).
- **Mode**: Choose **Domain Mapper** (full recon) or **URL Scanner** (directory/path scan).
- **Threads**: Number of threads (default 50).
- **Save to file**: Optional path to save the report as Markdown (e.g. `results.md`).
- **Run scan**: Starts the scan in the background; the report appears in the text area when finished.

Scans run in a background thread so the window stays responsive. Use the GUI on Windows, macOS, or Linux (with a Tk-capable Python install).

### Interactive Mode (Menu)

When you run the tool, you'll see a menu with the following options:

1. **Domain Mapper** - Comprehensive domain reconnaissance
2. **URL Scanner** - Scan for accessible URLs in the root domain
3. **Change Domain** - Change the target domain
4. **Exit** - Exit the tool

After each scan completes, you'll return to the menu automatically, allowing you to run multiple scans or change domains without restarting the tool.

```bash
python domain_mapper.py example.com
```

### Direct Mode Selection

Skip the menu by specifying a mode:

```bash
# Run Domain Mapper directly
python domain_mapper.py example.com --mode 1

# Run URL Scanner directly
python domain_mapper.py example.com --mode 2
```

### Save Results to File

```bash
python domain_mapper.py example.com -o results.md
```

Results are saved as Markdown (.md) format. If you don't specify the extension, `.md` will be added automatically.

### Adjust Thread Count

```bash
python domain_mapper.py example.com -t 100
```

### Quiet Mode (Less Verbose)

```bash
python domain_mapper.py example.com -q
```

### Command Line Options

```
positional arguments:
  domain                Target domain to map (optional if using menu)

optional arguments:
  -h, --help            show this help message and exit
  -o OUTPUT, --output OUTPUT
                        Output Markdown file for results (.md)
  -t THREADS, --threads THREADS
                        Number of threads for scanning (default: 50)
  -q, --quiet           Disable verbose output
  -m MODE, --mode MODE  Mode: 1=Domain Mapper, 2=URL Scanner (skips menu)
```

## Output

The tool provides:

1. **Real-time Progress**: Progress bars for all scanning operations
2. **Color-coded Messages**: 
   - ✓ Green for successful findings
   - ℹ Blue for informational messages
   - ✗ Red for errors
3. **Summary Table**: Overview of all findings
4. **Human-Readable Output**: Formatted text output when no file is specified
5. **Markdown Export**: Save results to Markdown (.md) file for documentation

## Example Output

### Menu Selection

```
╭─────────────────────────────────────────╮
│ Domain Mapper - Pentesting Tool         │
│ Target Domain: example.com              │
╰─────────────────────────────────────────╯

Select an option:
  1 - Run Domain Mapper (DNS, Subdomains, Ports, SSL, etc.)
  2 - Scan for Accessible URLs in Root Domain
  3 - Change Domain
  4 - Exit

Enter your choice (1-4):
```

### Domain Mapper Output

```
╭─────────────────────────────────────────╮
│ Domain Mapper                           │
│ Target: example.com                     │
│ Threads: 50                             │
│ Verbose: True                           │
╰─────────────────────────────────────────╯

DNS Enumeration
✓ Found 1 A record(s)
✓ Found 2 MX record(s)
✓ Found 1 TXT record(s)
...

Subdomain Enumeration
Enumerating subdomains: 100%|████████| 100/100
✓ Found subdomain: www.example.com
✓ Found subdomain: mail.example.com
...

Port Scanning: example.com
Scanning ports: 100%|████████| 25/25
✓ Port 80 is open (HTTP)
✓ Port 443 is open (HTTPS)
...

┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Domain Mapping Summary                  ┃
┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┫
┃ Domain              │ example.com       ┃
┃ Subdomains Found    │ 5                 ┃
┃ IP Addresses        │ 2                 ┃
┃ Open Ports          │ 3                 ┃
┃ Errors              │ 0                 ┃
┃ Scan Duration       │ 45.23 seconds     ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
```

### URL Scanner Output

```
╭─────────────────────────────────────────╮
│ URL Scanner                             │
│ Target: example.com                     │
│ Paths to check: 100                     │
│ Threads: 50                             │
│ Verbose: True                           │
╰─────────────────────────────────────────╯

Scanning for Accessible URLs
✓ https://example.com/robots.txt - Status: 200 (1234 bytes)
✓ https://example.com/admin - Status: 401 (567 bytes)
✓ https://example.com/api - Status: 200 (8901 bytes)
...

┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ URL Scanning Summary                    ┃
┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┫
┃ Domain              │ example.com       ┃
┃ Total URLs Checked  │ 100               ┃
┃ Accessible URLs     │ 15                ┃
┃ Status 200 (OK)     │ 8                 ┃
┃ Status 3xx (Redirects) │ 3             ┃
┃ Status 4xx (Auth/Forbidden) │ 4        ┃
┃ Scan Duration       │ 12.45 seconds    ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
```

## Security Note

⚠️ **This tool is for authorized security testing only.** Only use this tool on domains you own or have explicit permission to test. Unauthorized scanning and reconnaissance may be illegal in your jurisdiction.

## Requirements

- Python 3.7+
- See `requirements.txt` for Python package dependencies

## License

This tool is provided as-is for educational and authorized security testing purposes.
