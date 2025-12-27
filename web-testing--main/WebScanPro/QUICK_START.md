# WebScanPro - Quick Reference Card

## Install & Setup (First Time Only)

```powershell
# Activate virtual environment
venv\Scripts\activate

# Install all dependencies
pip install -r requirements.txt

# Optional: Install PDF support
pip install weasyprint
```

---

## Run Scan & Generate Report (One Command)

```powershell
python advanced_scan.py --url http://testphp.vulnweb.com --scan-all --report html
```

**That's it!** Your report will be in: `dist/security_report_*.html`

---

## View & Export Report

```powershell
# Open in browser
start dist/security_report_*.html

# Generate PDF version
python advanced_scan.py --url http://testphp.vulnweb.com --scan-all --report pdf
```

---

## Test Targets (Legal)

### ✅ TestPhp (Intentionally Vulnerable)
```powershell
python advanced_scan.py --url http://testphp.vulnweb.com --scan-all --report html
```

### ✅ DVWA (Local Testing)
```powershell
docker run -d -p 80:80 vulnerables/web-dvwa
python advanced_scan.py --url http://localhost/dvwa --scan-all --report html
```

### ✅ Juice Shop (Local Testing)
```powershell
docker run -d -p 3000:3000 bkimminich/juice-shop
python advanced_scan.py --url http://localhost:3000 --scan-all --report html
```

### ✅ Your Own Website
```powershell
python advanced_scan.py --url http://localhost:8000 --scan-all --report html
```

### ❌ Third-Party Sites (Illegal without permission)
```powershell
# DO NOT RUN THIS - Unauthorized access
python advanced_scan.py --url http://www.someone-elses-site.com --scan-all --report html
```

---

## Common Options

```powershell
# Verbose output (shows details)
python advanced_scan.py --url http://target.com --scan-all --report html --verbose

# Custom filename
python advanced_scan.py --url http://target.com --scan-all --report html --output my_report.html

# Deeper crawling (default is 2)
python advanced_scan.py --url http://target.com --scan-all --report html --depth 3

# PDF output
python advanced_scan.py --url http://target.com --scan-all --report pdf
```

---

## Report Files Generated

```
dist/
  ├── security_report_20251227_164236.html  ← Open this!
  └── security_report_20251227_164236.pdf   ← (if --report pdf)

reports/
  ├── scan_results_20251227_164236.json     ← Raw conversion
  └── crawl_results_20251227_164236.json    ← Crawler data
```

---

## What Gets Tested

| Test | Finds | Severity |
|------|-------|----------|
| 🕸️ Crawler | Pages, Forms, Links | Info |
| 💉 SQL Injection | Database exploits | High |
| 🚀 XSS | Script injection | High |
| 🔐 Authentication | Login bypass, defaults | High/Medium |
| 🚪 Access Control | Unauthorized access | High |

---

## Report Features

✨ **Cover Page** - Title, timestamp, host, stats
📊 **Chart** - Severity breakdown visualization  
📋 **Issues** - Detailed vulnerability cards
🔍 **Search** - Filter issues
📋 **Copy** - Copy-to-clipboard buttons
🖨️ **Print** - Export to PDF from browser
📱 **Mobile** - Works on all devices

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `ModuleNotFoundError: requests` | `pip install -r requirements.txt` |
| `jinja2 not found` | `pip install jinja2` |
| `PDF generation fails` | `pip install weasyprint` |
| No report generated | Check `dist/` folder |
| Report is blank | Ensure target has vulnerabilities |

---

## File Locations

| File | Purpose | Location |
|------|---------|----------|
| Scanner Script | Run scans | `advanced_scan.py` |
| Report Generator | Create HTML/PDF | `scripts/generate_report.py` |
| Template | Report design | `templates/report.html` |
| Styles | Report CSS | `static/css/report.css` |
| Scripts | Report JS | `static/js/report.js` |
| Output | Generated reports | `dist/` |
| Data | Scan results | `reports/` |

---

## Example Workflow

```powershell
# 1. Setup (first time)
pip install -r requirements.txt
pip install weasyprint

# 2. Run scan
python advanced_scan.py --url http://testphp.vulnweb.com --scan-all --report html

# 3. View report
start dist/security_report_*.html

# 4. Generate PDF
python advanced_scan.py --url http://testphp.vulnweb.com --scan-all --report pdf

# 5. Share PDF
# Open dist/security_report_*.pdf
```

---

## Full Command Reference

```powershell
# Basic HTML report
python advanced_scan.py --url [URL] --scan-all --report html

# With PDF
python advanced_scan.py --url [URL] --scan-all --report pdf

# Verbose mode
python advanced_scan.py --url [URL] --scan-all --report html --verbose

# Custom output
python advanced_scan.py --url [URL] --scan-all --report html --output [filename]

# Deeper crawling
python advanced_scan.py --url [URL] --scan-all --report html --depth 4
```

---

## Legal Reminder

⚠️ **Only test with permission!**

- ✅ Your own apps
- ✅ DVWA/Juice Shop (test apps)
- ✅ Apps you have written permission for
- ❌ Third-party sites without permission
- ❌ Production systems without contract

Unauthorized testing = **Illegal**

---

## Get Help

- 📖 Full Guide: [ADVANCED_SCAN_GUIDE.md](ADVANCED_SCAN_GUIDE.md)
- 🔧 Technical Details: [REPORT_FIX_SUMMARY.md](REPORT_FIX_SUMMARY.md)
- 📚 Main Docs: [README.md](README.md)
- 💡 Usage: [USAGE_GUIDE.md](USAGE_GUIDE.md)

---

**Happy Scanning!** 🔒
