# WebScanPro 🔒

Automated Web Application Security Testing Tool — a modular, Python-based scanner for discovering common web vulnerabilities such as SQL Injection (SQLi), Cross‑Site Scripting (XSS), Broken Authentication, and Insecure Direct Object References (IDOR).

---

## Table of Contents

- [Project Overview](#project-overview)
- [Features](#features)
- [Project Structure](#project-structure)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
  - [Basic Usage](#basic-usage)
  - [Advanced Options](#advanced-options)
  - [Command Line Arguments](#command-line-arguments)
- [Modules & Documentation](#modules--documentation)
- [Reports](#reports)
- [Recommended Testing Targets](#recommended-testing-targets)
- [Development Timeline & Status](#development-timeline--status)
- [Contributing](#contributing)
- [Legal Disclaimer](#legal-disclaimer)
- [License](#license)
- [Author & Contact](#author--contact)
- [Acknowledgments & Resources](#acknowledgments--resources)

---

## Project Overview

WebScanPro is an internship project that provides a flexible, extensible CLI tool to automate security testing against intentionally vulnerable applications (DVWA, OWASP Juice Shop, etc.). The scanner focuses on discoverable web inputs and automates a number of detection techniques for common vulnerability classes.

---

## Features

- Crawling and form discovery with configurable depth
- SQL Injection detection (error-based, boolean blind, time-based)
- Reflected XSS scanning with context-aware payloads
- Authentication security testing (default creds, session management, brute-force checks)
- IDOR and access control testing (horizontal escalation, path traversal, forced browsing)
- Report generation (HTML, PDF, JSON)
- Configurable rate-limiting, verbose mode, and modular architecture for extensibility

---

## Project Structure

```
WebScanPro/
├── modules/
│   ├── crawler.py
│   ├── sql_inj.py
│   ├── xss_scanner.py
│   ├── auth_test.py
│   └── access_ctrl.py
├── reports/
├── README.md
├── requirements.txt
├── .gitignore
└── main.py
```

Each module is designed to be reusable and to accept crawler output (JSON) as input when applicable.

---

## Requirements

- Python 3.8+
- pip
- (Optional) virtualenv / venv

Example dependencies (see requirements.txt):
- requests
- beautifulsoup4
- lxml
- reportlab

---

## Installation

1. Clone the repository
   ```bash
   git clone https://github.com/jangavenu09/WebScanPro.git
   cd WebScanPro
   ```

2. Create and activate a virtual environment (recommended)
   ```bash
   python -m venv venv
   # Windows
   venv\Scripts\activate
   # macOS / Linux
   source venv/bin/activate
   ```

3. Install dependencies
   ```bash
   pip install -r requirements.txt
   ```

---

## Usage

Basic usage:
```bash
python main.py --url https://target-website.com
```

Advanced usage examples:
```bash
# Crawl and scan all vulnerability types
python main.py --url https://target-website.com --scan-all

# Scan only for SQLi and XSS
python main.py --url https://target-website.com --sqli --xss

# Generate an HTML report
python main.py --url https://target-website.com --scan-all --report html
```

Command line arguments:
- `--url` : Target URL to scan (required)
- `--crawl` : Enable web crawling
- `--sqli` : Test for SQL Injection
- `--xss` : Test for XSS vulnerabilities
- `--auth` : Test authentication mechanisms
- `--idor` : Test for IDOR / access control issues
- `--scan-all` : Run all vulnerability tests
- `--report` : Generate report; options: `html`, `pdf`, `json`
- `--depth` : Crawling depth (default: 2)
- `--verbose` : Enable verbose output

---

## Modules & Documentation (Summary)

- modules/crawler.py
  - Discovers internal links and forms
  - Extracts form metadata (method, action, inputs)
  - Produces structured JSON output for scanners

- modules/sql_inj.py
  - Error-based, boolean-based, and time-based SQLi detection
  - Tests GET/POST parameters and form inputs

- modules/xss_scanner.py
  - Reflected XSS detection with context-aware payloads
  - Tests GET/POST parameters and form inputs; decodes entities for comparison

- modules/auth_test.py
  - Default credentials testing, session management checks, brute-force protections
  - Cookie flags (HttpOnly, Secure), password reset/user enumeration checks

- modules/access_ctrl.py
  - IDOR detection: horizontal escalation, path traversal payloads, forced browsing

- modules/report_generator.py
  - HTML, PDF, and JSON output with severity ratings and statistics

---

## Reports

Reports are written to the `reports/` directory and include:
- Summary and detailed vulnerability listings
- Severity ratings (Critical, High, Medium, Low)
- Proof-of-concept payloads and reproduction steps
- Remediation recommendations
- HTML (styled dashboard), PDF (ReportLab), and machine-readable JSON formats

### Modern HTML Report Generation

WebScanPro includes a professional HTML report generator with an interactive UI, powered by Jinja2 templates.

#### Features

- **Cover Page**: Report title, generation timestamp, scanner version, target host, and issue statistics
- **Executive Summary**: Badge counts by severity (High/Medium/Low/Info), interactive bar chart
- **Table of Contents**: Quick navigation with links to each issue
- **Issue Details** (collapsible by default):
  - Title, severity badge, confidence level
  - Description and remediation steps
  - References with external links
  - Request/Response syntax highlighting with copy-to-clipboard buttons
  - Vulnerability classifications (CWE, CAPEC)
- **Interactive Features**:
  - Search/filter issues
  - Expand/collapse individual issues
  - Copy request/response data to clipboard
  - Print/Export to PDF button
  - Smooth scrolling navigation
- **Print & PDF Friendly**: Professional styling optimized for printing and PDF export
- **Responsive Design**: Works on desktop, tablet, and mobile devices
- **Accessibility**: Semantic HTML with proper ARIA labels

#### Generating Reports from JSON

##### Basic Usage

Generate an HTML report from a JSON scanner export:

```bash
# Generate HTML report
python scripts/generate_report.py sample/sample_scan.json

# Output: dist/report.html
```

##### Advanced Options

```bash
# Specify output filename
python scripts/generate_report.py sample/sample_scan.json --output my_report.html

# Generate PDF (requires WeasyPrint or wkhtmltopdf)
python scripts/generate_report.py sample/sample_scan.json --pdf

# Specify output directory
python scripts/generate_report.py sample/sample_scan.json -d reports/ --pdf

# Verbose logging
python scripts/generate_report.py sample/sample_scan.json --verbose
```

#### Expected JSON Schema

WebScanPro report generator expects JSON in this format:

```json
{
  "title": "Security Scan Report",
  "generated_at": "2025-12-27T15:30:45+05:30",
  "scanner_version": "WebScanPro v1.0.0",
  "host": "https://target.com",
  "path": "/",
  "totals": {
    "total": 5,
    "high": 1,
    "medium": 2,
    "low": 1,
    "info": 1
  },
  "issues": [
    {
      "title": "Issue Title",
      "severity": "High",
      "confidence": "Firm",
      "host": "https://target.com",
      "path": "/endpoint",
      "parameter": "param_name",
      "description": "Detailed description of the issue...",
      "remediation": "How to fix this issue...",
      "references": [
        {
          "title": "Reference Title",
          "url": "https://example.com"
        }
      ],
      "request": "GET /endpoint HTTP/1.1\nHost: target.com\n...",
      "response": "HTTP/1.1 200 OK\n...",
      "classifications": ["CWE-693", "CAPEC-103"]
    }
  ]
}
```

#### Viewing the Report

1. After generating, open the HTML file in your browser:
   ```bash
   # Windows
   start dist/report.html
   
   # macOS
   open dist/report.html
   
   # Linux
   xdg-open dist/report.html
   ```

2. **Export to PDF**: Click the "Print / Export PDF" button in the report header, then:
   - Print dialog opens
   - Select "Save as PDF" in the printer dropdown
   - Click "Save"

3. **Download JSON**: Click "Download JSON" to get the raw data

#### Installing PDF Dependencies

For server-side PDF generation using the `--pdf` flag:

##### Option 1: WeasyPrint (Recommended)

```bash
pip install weasyprint
```

On Windows, WeasyPrint requires additional libraries. Follow the [WeasyPrint installation guide](https://doc.courtbouillon.org/weasyprint/stable/first_steps/install.html).

##### Option 2: wkhtmltopdf

Download and install from: https://wkhtmltopdf.org/

```bash
# Verify installation
wkhtmltopdf --version
```

#### Example Workflow

1. **Run security scan:**
   ```bash
   python main.py --url http://localhost/dvwa --scan-all
   ```

2. **Convert scanner output to HTML report:**
   ```bash
   python scripts/generate_report.py reports/scan_output.json --output security_report.html
   ```

3. **View report:**
   ```bash
   # Open in browser
   start dist/security_report.html
   ```

4. **Export to PDF:**
   - Use the "Print / Export PDF" button in the report, OR
   - Run with `--pdf` flag for server-side generation:
   ```bash
   python scripts/generate_report.py reports/scan_output.json --pdf
   ```

#### Sample Report

See [sample/sample_scan.json](sample/sample_scan.json) for a complete example. Generate it:

```bash
python scripts/generate_report.py sample/sample_scan.json
# Output: dist/report.html
```

#### QA/Testing Checklist

Verify your generated reports with these steps:

- [ ] Cover page displays correctly (title, date, host, totals)
- [ ] Chart.js bar chart renders with correct counts by severity
- [ ] TOC links navigate to issues smoothly
- [ ] Each issue is collapsed by default
- [ ] Clicking issue header expands details
- [ ] Request/Response blocks are syntax-highlighted
- [ ] Copy buttons work and show confirmation toast
- [ ] Print preview shows professional layout with cover page first
- [ ] Printed PDF includes all issues with proper page breaks
- [ ] Search box filters issues by title/description
- [ ] Download JSON button works

#### Troubleshooting

| Issue | Solution |
|-------|----------|
| `Template not found` | Ensure `templates/report.html` exists and script is run from project root |
| `Module jinja2 not found` | Run `pip install jinja2` |
| `PDF generation fails` | Install WeasyPrint: `pip install weasyprint` or wkhtmltopdf |
| Chart.js not loading | Check internet connection; CDN links are used in template |
| Syntax highlighting missing | highlight.js is loaded via CDN in the template |

---

## Recommended Testing Targets

Use only on systems you own or have explicit permission to test.

- DVWA: http://localhost/dvwa — https://github.com/digininja/DVWA
- OWASP Juice Shop: http://localhost:3000 — https://github.com/juice-shop/juice-shop

IMPORTANT: Unauthorized security testing is illegal. Obtain explicit permission before scanning third-party systems.

---

## Development Timeline & Current Status

This project was developed iteratively across multiple weeks. All core modules (crawler, SQLi, XSS, auth testing, IDOR, report generation) are implemented and integrated. See module docstrings and the `modules/` folder for per-file usage examples.

---

## Contributing

Contributions and suggestions are welcome. Suggested workflow:
1. Fork the repository
2. Create a feature branch: `git checkout -b feature/YourFeature`
3. Commit changes: `git commit -m "Add feature"`
4. Push and open a pull request

Please follow secure coding best practices and avoid adding payloads or features that enable unauthorized exploitation.

---

## Legal Disclaimer

WebScanPro is provided for educational purposes and authorized security testing only. By using this tool you agree to:
- Only scan systems you own or have written permission to test
- Accept legal responsibility for your actions
- The authors and maintainers are not liable for misuse

---

## License

This project is provided under the MIT License. See the LICENSE file for details.

---

## Author & Contact

- Author: jangavenu09 (replace with your full name if desired)
- GitHub: https://github.com/jangavenu09
- Email:  jangavenu09@gmail.com 

---

## Acknowledgments & Resources

- OWASP Top 10 — https://owasp.org/www-project-top-ten/
- Web Security Academy — https://portswigger.net/web-security
- DVWA — https://github.com/digininja/DVWA
- OWASP Juice Shop — https://github.com/juice-shop/juice-shop
- Requests — https://requests.readthedocs.io/
- BeautifulSoup — https://www.crummy.com/software/BeautifulSoup/bs4/doc/

---
