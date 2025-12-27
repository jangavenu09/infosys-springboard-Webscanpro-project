# WebScanPro - Quick Start Guide

## Installation

1. **Activate your virtual environment:**
   ```powershell
   cd "E:\Git hub\web-testing-\WebScanPro"
   cd "c:\git hub\infosys-springboard-Webscanpro-project\web-testing--main\WebScanPro"   ```

2. **Install/Update dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

## Usage Examples

### 1. Basic Web Crawling
```powershell
python main.py --url http://testphp.vulnweb.com --crawl
```

### 2. SQL Injection Testing
```powershell
python main.py --url http://testphp.vulnweb.com --sqli
```

### 3. XSS Vulnerability Scanning
```powershell
python main.py --url http://testphp.vulnweb.com --xss
```

### 4. Authentication Testing
```powershell
python main.py --url http://localhost/dvwa --auth
```

### 5. IDOR Testing
```powershell
python main.py --url http://testphp.vulnweb.com --idor
```

### 6. Complete Security Scan
```powershell
python main.py --url http://testphp.vulnweb.com --scan-all
```

### 7. Scan with HTML Report
```powershell
python main.py --url http://testphp.vulnweb.com --scan-all --report html
```

### 8. Scan with PDF Report
```powershell
python main.py --url http://testphp.vulnweb.com --scan-all --report pdf
```

### 9. Verbose Mode (Debug)
```powershell
python main.py --url http://testphp.vulnweb.com --scan-all --verbose
```

### 10. Custom Crawl Depth
```powershell
python main.py --url http://testphp.vulnweb.com --crawl --depth 3
```

## Testing Against DVWA

1. **Install DVWA:**
   ```powershell
   # Using Docker
   docker run -d -p 80:80 vulnerables/web-dvwa
   ```

2. **Run scan:**
   ```powershell
   python main.py --url http://localhost/dvwa --scan-all --report html
   ```

## Testing Against Juice Shop

1. **Install Juice Shop:**
   ```powershell
   # Using Docker
   docker run -d -p 3000:3000 bkimminich/juice-shop
   ```

2. **Run scan:**
   ```powershell
   python main.py --url http://localhost:3000 --scan-all --report html
   ```

## Module-Specific Usage

### Run individual modules:

**Crawler only:**
```powershell
python modules/crawler.py http://testphp.vulnweb.com 2
```

**SQL Injection only:**
```powershell
python modules/sql_inj.py http://testphp.vulnweb.com
```

**XSS Scanner only:**
```powershell
python modules/xss_scanner.py http://testphp.vulnweb.com
```

**Authentication Tester only:**
```powershell
python modules/auth_test.py http://localhost/dvwa
```

**IDOR Tester only:**
```powershell
python modules/access_ctrl.py http://testphp.vulnweb.com
```

## Output Files

All scan results are saved in the `reports/` directory:
- `crawl_results_TIMESTAMP.json` - Crawler output
- `security_report_TIMESTAMP.html` - HTML report
- `security_report_TIMESTAMP.pdf` - PDF report
- `security_report_TIMESTAMP.json` - JSON report

## Command Line Options

| Option | Description |
|--------|-------------|
| `--url` | Target URL (required) |
| `--crawl` | Run web crawler |
| `--sqli` | Test for SQL Injection |
| `--xss` | Test for XSS |
| `--auth` | Test authentication |
| `--idor` | Test for IDOR |
| `--scan-all` | Run all tests |
| `--depth N` | Crawl depth (default: 2) |
| `--report FORMAT` | Generate report (html/pdf/json) |
| `--verbose` | Verbose output |

## Important Notes

⚠️ **Legal Warning:** Only test applications you own or have written permission to test!

⚠️ **Rate Limiting:** The tool includes delays to avoid overwhelming servers

⚠️ **False Positives:** Always manually verify findings before reporting

## Troubleshooting

**Issue:** Module import errors
```powershell
# Solution: Reinstall dependencies
pip install -r requirements.txt
```

**Issue:** PDF generation fails
```powershell
# Solution: Install reportlab
pip install reportlab
```

**Issue:** Connection timeout
```powershell
# Solution: Increase timeout or check network connectivity
# Edit the module files to increase timeout values
```

## Example Workflow

1. **Crawl the target:**
   ```powershell
   python main.py --url http://target.com --crawl --depth 3
   ```

2. **Run vulnerability scans:**
   ```powershell
   python main.py --url http://target.com --sqli --xss --idor
   ```

3. **Generate report:**
   ```powershell
   python main.py --url http://target.com --scan-all --report html
   ```

4. **View report:**
   - Open `reports/security_report_TIMESTAMP.html` in browser

## Support

For issues or questions:
- Check the README.md for detailed documentation
- Review module docstrings in the code
- Ensure you're using Python 3.8+
