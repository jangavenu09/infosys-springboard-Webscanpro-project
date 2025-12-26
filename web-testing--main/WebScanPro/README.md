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
