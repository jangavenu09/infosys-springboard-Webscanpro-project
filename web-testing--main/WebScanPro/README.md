# WebScanPro 🔒

**Automated Web Application Security Testing Tool**

A comprehensive Python-based security scanning tool designed to identify common web vulnerabilities including SQL Injection, Cross-Site Scripting (XSS), Broken Authentication, and Insecure Direct Object References (IDOR).

---

## 📋 Project Overview

WebScanPro is an internship project aimed at building a modular, extensible web application security scanner. The tool automates vulnerability detection against intentionally vulnerable applications like DVWA and OWASP Juice Shop.

### Target Vulnerabilities
- ✅ SQL Injection (SQLi)
- ✅ Cross-Site Scripting (XSS)
- ✅ Broken Authentication
- ✅ Insecure Direct Object References (IDOR)

---

## 🏗️ Project Structure

```
WebScanPro/
├── modules/
│   ├── crawler.py       # Web crawler and form discovery
│   ├── sql_inj.py       # SQL Injection testing module
│   ├── xss_scanner.py   # XSS vulnerability scanner
│   ├── auth_test.py     # Authentication testing
│   └── access_ctrl.py   # IDOR and access control testing
├── reports/             # Generated security reports (HTML/PDF)
├── README.md            # Project documentation
├── requirements.txt     # Python dependencies
├── .gitignore          # Git ignore rules
└── main.py             # Application entry point
```

---

## 🚀 Installation & Setup

### Prerequisites
- Python 3.8 or higher
- pip package manager
- Git (for version control)

### Installation Steps

1. **Clone the repository**
   ```bash
   git clone https://github.com/yourusername/WebScanPro.git
   cd WebScanPro
   ```

2. **Create a virtual environment (recommended)**
   ```bash
   python -m venv venv
   
   # On Windows
   venv\Scripts\activate
   
   # On Linux/Mac
   source venv/bin/activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

---

## 💻 Usage

### Basic Usage

```bash
python main.py --url https://target-website.com
```

### Advanced Options

```bash
# Crawl and scan for all vulnerabilities
python main.py --url https://target-website.com --scan-all

# Scan specific vulnerability types
python main.py --url https://target-website.com --sqli --xss

# Generate detailed report
python main.py --url https://target-website.com --report html
```

### Command Line Arguments

| Argument | Description | Example |
|----------|-------------|---------|
| `--url` | Target URL to scan | `--url https://example.com` |
| `--crawl` | Enable web crawling | `--crawl` |
| `--sqli` | Test for SQL Injection | `--sqli` |
| `--xss` | Test for XSS vulnerabilities | `--xss` |
| `--auth` | Test authentication mechanisms | `--auth` |
| `--idor` | Test for IDOR vulnerabilities | `--idor` |
| `--scan-all` | Run all vulnerability tests | `--scan-all` |
| `--report` | Generate report (html/pdf) | `--report html` |
| `--depth` | Crawling depth (default: 2) | `--depth 3` |

---

## 🧪 Testing Environment

### Recommended Test Targets

**DVWA (Damn Vulnerable Web Application)**
- URL: http://localhost/dvwa
- Setup: https://github.com/digininja/DVWA

**OWASP Juice Shop**
- URL: http://localhost:3000
- Setup: https://github.com/juice-shop/juice-shop

⚠️ **IMPORTANT**: Only test against applications you own or have explicit permission to test. Unauthorized security testing is illegal.

---

## 📅 Development Timeline

| Week | Module | Status |
|------|--------|--------|
| Week 1 | Project Setup & Planning | ✅ Complete |
| Week 2 | Web Crawler Implementation | ✅ Complete |
| Week 3 | SQL Injection Scanner | 🚧 In Progress |
| Week 4 | XSS Vulnerability Scanner | ⏳ Pending |
| Week 5 | Authentication Testing | ⏳ Pending |
| Week 6 | IDOR Testing | ⏳ Pending |
| Week 7 | Report Generation | ⏳ Pending |
| Week 8 | Testing & Documentation | ⏳ Pending |

---

## 🔧 Module Documentation

### Crawler Module (`crawler.py`)

The crawler module discovers all accessible pages and forms on a target website.

**Features:**
- Discovers internal links within the same domain
- Identifies HTML forms and input fields
- Extracts form metadata (method, action, input names/types)
- Outputs structured JSON data for vulnerability scanners

**Usage Example:**
```python
from modules.crawler import WebCrawler

crawler = WebCrawler("https://target.com")
results = crawler.crawl(max_depth=2)
print(results)
```

### SQL Injection Module (`sql_inj.py`)
*Documentation to be added*

### XSS Scanner Module (`xss_scanner.py`)
*Documentation to be added*

### Authentication Testing Module (`auth_test.py`)
*Documentation to be added*

### Access Control Module (`access_ctrl.py`)
*Documentation to be added*

---

## 📊 Reports

Security scan reports are automatically generated in the `reports/` directory. Reports include:
- Summary of vulnerabilities found
- Severity ratings (Critical, High, Medium, Low)
- Proof-of-concept payloads
- Remediation recommendations

---

## 🤝 Contributing

This is an internship project, but suggestions and improvements are welcome!

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## ⚖️ Legal Disclaimer

This tool is designed for **educational purposes** and **authorized security testing only**. 

- Only use this tool on applications you own or have written permission to test
- Unauthorized access to computer systems is illegal
- The developers assume no liability for misuse of this software

---

## 📝 License

This project is licensed under the MIT License - see the LICENSE file for details.

---

## 👨‍💻 Author

**Your Name**
- GitHub: [@yourusername](https://github.com/yourusername)
- LinkedIn: [Your LinkedIn](https://linkedin.com/in/yourprofile)
- Email: your.email@example.com

---

## 🙏 Acknowledgments

- OWASP Top 10 Project
- DVWA Development Team
- OWASP Juice Shop Project
- Python Security Community

---

## 📚 Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [Web Security Academy](https://portswigger.net/web-security)
- [Python Requests Documentation](https://requests.readthedocs.io/)
- [BeautifulSoup Documentation](https://www.crummy.com/software/BeautifulSoup/bs4/doc/)

---

**⚠️ Remember: With great power comes great responsibility. Use this tool ethically!**
