# WebScanPro - Professional Report Generation Guide

## Quick Start (One Command!)

```powershell
python advanced_scan.py --url http://testphp.vulnweb.com --scan-all --report html
```

This will:
1. ✅ Crawl the website
2. ✅ Test for SQL Injection
3. ✅ Test for XSS
4. ✅ Test authentication
5. ✅ Test access control (IDOR)
6. ✅ Generate a **professional HTML report** automatically

---

## Step-by-Step: Test & Generate Report

### Step 1: Run the Advanced Scan
```powershell
python advanced_scan.py --url http://testphp.vulnweb.com --scan-all --report html --verbose
```

**What this does:**
- Scans the target website for vulnerabilities
- Generates intermediate JSON data
- Converts to professional format
- Creates beautiful HTML report in `dist/` folder

### Step 2: View the Report
```powershell
# Open in your default browser
start dist/security_report_*.html
```

### Step 3: Export to PDF (Optional)
```powershell
python advanced_scan.py --url http://testphp.vulnweb.com --scan-all --report pdf
```

Requires WeasyPrint:
```powershell
pip install weasyprint
```

---

## Features of Generated Report

✨ **Professional Cover Page**
- Report title and timestamp
- Scanner version and target host
- Issue statistics (High/Medium/Low/Info)

📊 **Executive Summary**
- Severity badges (counts by severity level)
- Interactive bar chart
- Table of Contents with navigation

📋 **Detailed Issues**
- Each issue shows:
  - Title, severity, confidence level
  - Description and remediation steps
  - Request/Response data (syntax-highlighted)
  - References with external links
  - CWE/CAPEC classifications

🔧 **Interactive Features**
- Expand/collapse issue details
- Search and filter issues
- Copy request/response to clipboard
- Print-friendly styling
- "Export to PDF" button in report

---

## All Command Options

### Basic Scanning
```powershell
# Generate HTML report (default)
python advanced_scan.py --url http://target.com --scan-all --report html

# Generate PDF report
python advanced_scan.py --url http://target.com --scan-all --report pdf

# Custom output filename
python advanced_scan.py --url http://target.com --scan-all --report html --output my_report.html

# Verbose mode (shows details)
python advanced_scan.py --url http://target.com --scan-all --report html --verbose

# Custom crawl depth
python advanced_scan.py --url http://target.com --scan-all --report html --depth 3
```

### Testing Environments

**DVWA (Vulnerable Test App)**
```powershell
# Start DVWA
docker run -d -p 80:80 vulnerables/web-dvwa

# Scan it
python advanced_scan.py --url http://localhost/dvwa --scan-all --report html
```

**OWASP Juice Shop**
```powershell
# Start Juice Shop
docker run -d -p 3000:3000 bkimminich/juice-shop

# Scan it
python advanced_scan.py --url http://localhost:3000 --scan-all --report html
```

**Local Website**
```powershell
python advanced_scan.py --url http://localhost:8000 --scan-all --report html
```

---

## Report Output Files

After running a scan, you'll find:

```
dist/
  ├── security_report_YYYYMMDD_HHMMSS.html    ← Open in browser
  └── security_report_YYYYMMDD_HHMMSS.pdf     ← (if --report pdf)

reports/
  ├── scan_results_YYYYMMDD_HHMMSS.json       ← Raw data
  ├── crawl_results_YYYYMMDD_HHMMSS.json      ← Crawler output
  └── ...
```

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `ModuleNotFoundError: requests` | `pip install -r requirements.txt` |
| `jinja2 not found` | `pip install jinja2` |
| PDF generation fails | `pip install weasyprint` |
| Report not generated | Check `dist/` folder exists |
| Blank report | Ensure scanner found vulnerabilities |

---

## Example Workflow

```powershell
# 1. Activate venv (if needed)
venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt
pip install weasyprint

# 3. Run comprehensive scan
python advanced_scan.py --url http://testphp.vulnweb.com --scan-all --report html --verbose

# 4. Open report
start dist/security_report_*.html

# 5. Export to PDF (from browser or CLI)
python advanced_scan.py --url http://testphp.vulnweb.com --scan-all --report pdf
start dist/security_report_*.pdf
```

---

## What Each Phase Checks

✅ **Phase 1: Web Crawling**
- Discovers pages, links, forms
- Maps the application structure

✅ **Phase 2: SQL Injection**
- Tests database parameters
- Error-based, blind, time-based methods

✅ **Phase 3: XSS (Cross-Site Scripting)**
- Tests input fields for script injection
- Reflected and stored XSS

✅ **Phase 4: Authentication Testing**
- Default credentials
- Session management
- Password reset issues

✅ **Phase 5: Access Control (IDOR)**
- Horizontal escalation
- Unauthorized access
- Path traversal

---

## Tips for Best Results

1. **Target authorized apps only** - Get permission before testing
2. **Use verbose mode** - Shows more details: `--verbose`
3. **Increase crawl depth** - For large apps: `--depth 3` or `--depth 4`
4. **Check report file size** - Large reports load slower in browser
5. **Export to PDF** - For sharing with stakeholders
6. **Review false positives** - Security findings should be verified manually

---

## Legal Notice

⚠️ **IMPORTANT:** Only scan applications you own or have **written permission** to test. Unauthorized testing is **illegal**.

- [✅] Your own applications
- [✅] DVWA/Juice Shop (test apps)
- [❌] Third-party websites (without permission)
- [❌] Customer production systems (without contract)

---

## Need Help?

- See [README.md](README.md) for full documentation
- Check [USAGE_GUIDE.md](USAGE_GUIDE.md) for examples
- Review [sample/sample_scan.json](sample/sample_scan.json) for sample report

Happy scanning! 🔒
