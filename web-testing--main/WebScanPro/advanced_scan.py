#!/usr/bin/env python3
"""
WebScanPro - Advanced Scan & Report Generator
Integrated workflow: scan -> convert to JSON schema -> generate professional HTML report

Usage:
    python advanced_scan.py --url http://target.com --scan-all --report html
    python advanced_scan.py --url http://target.com --scan-all --report pdf
"""

import argparse
import sys
import json
import subprocess
from datetime import datetime
from pathlib import Path

# Import WebScanPro modules
from modules.crawler import WebCrawler
from modules.sql_inj import SQLiScanner
from modules.xss_scanner import XSSScanner
from modules.auth_test import AuthTester
from modules.access_ctrl import IDORTester


class AdvancedReportBuilder:
    """Build professional reports from WebScanPro scan results."""
    
    def __init__(self, target_url):
        self.target_url = target_url
        self.issues = []
        self.timestamp = datetime.now().isoformat()
    
    def add_issue(self, title, severity, confidence, host, path, description, 
                  remediation, request, response, references=None, classifications=None):
        """Add an issue to the report."""
        issue = {
            "title": title,
            "severity": severity,
            "confidence": confidence,
            "host": host,
            "path": path,
            "description": description,
            "remediation": remediation,
            "request": request if request else "No request data available",
            "response": response if response else "No response data available",
            "references": references or [],
            "classifications": classifications or []
        }
        self.issues.append(issue)
    
    def extract_sqli_issues(self, sqli_results):
        """Extract SQL Injection vulnerabilities."""
        if not sqli_results or 'vulnerabilities' not in sqli_results:
            return
        
        for vuln in sqli_results.get('vulnerabilities', []):
            self.add_issue(
                title=f"SQL Injection in {vuln.get('parameter', 'unknown')}",
                severity="High",
                confidence="Firm",
                host=self.target_url,
                path=vuln.get('url', '/'),
                description=f"SQL Injection vulnerability found. Method: {vuln.get('method', 'Unknown')}",
                remediation="Use parameterized queries and input validation. Implement WAF rules.",
                request=f"URL: {vuln.get('url', 'N/A')}\nParameter: {vuln.get('parameter', 'N/A')}\nPayload: {vuln.get('payload', 'N/A')}",
                response=f"Detection method: {vuln.get('detection_method', 'Unknown')}",
                references=[
                    {
                        "title": "OWASP SQL Injection",
                        "url": "https://owasp.org/www-community/attacks/SQL_Injection"
                    }
                ],
                classifications=["CWE-89"]
            )
    
    def extract_xss_issues(self, xss_results):
        """Extract XSS vulnerabilities."""
        if not xss_results or 'vulnerabilities' not in xss_results:
            return
        
        for vuln in xss_results.get('vulnerabilities', []):
            self.add_issue(
                title=f"Reflected XSS in {vuln.get('parameter', 'unknown')}",
                severity="High",
                confidence="Firm",
                host=self.target_url,
                path=vuln.get('url', '/'),
                description=f"Cross-Site Scripting (XSS) vulnerability detected. This allows attackers to inject malicious scripts.",
                remediation="Implement output encoding, CSP headers, and input validation. Use frameworks with auto-escaping.",
                request=f"URL: {vuln.get('url', 'N/A')}\nParameter: {vuln.get('parameter', 'N/A')}\nPayload: {vuln.get('payload', 'N/A')}",
                response=f"Reflected in response: {vuln.get('reflected_in', 'unknown')}",
                references=[
                    {
                        "title": "OWASP XSS Prevention",
                        "url": "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"
                    }
                ],
                classifications=["CWE-79"]
            )
    
    def extract_auth_issues(self, auth_results):
        """Extract authentication issues."""
        if not auth_results or 'vulnerabilities' not in auth_results:
            return
        
        for vuln in auth_results.get('vulnerabilities', []):
            severity = "High" if vuln.get('type') == 'default_credentials' else "Medium"
            self.add_issue(
                title=f"Authentication Issue: {vuln.get('type', 'Unknown')}",
                severity=severity,
                confidence="Firm",
                host=self.target_url,
                path=vuln.get('url', '/'),
                description=vuln.get('description', 'Authentication security issue detected.'),
                remediation=vuln.get('remediation', 'Implement strong authentication mechanisms.'),
                request=f"URL: {vuln.get('url', 'N/A')}",
                response="Authentication check performed",
                references=[
                    {
                        "title": "OWASP Authentication",
                        "url": "https://owasp.org/www-community/attacks/authentication-bypasses"
                    }
                ],
                classifications=["CWE-287"]
            )
    
    def extract_idor_issues(self, idor_results):
        """Extract IDOR vulnerabilities."""
        if not idor_results or 'vulnerabilities' not in idor_results:
            return
        
        for vuln in idor_results.get('vulnerabilities', []):
            self.add_issue(
                title=f"IDOR/Access Control: {vuln.get('type', 'Unauthorized Access')}",
                severity="High",
                confidence="Tentative",
                host=self.target_url,
                path=vuln.get('url', '/'),
                description=vuln.get('description', 'Insecure Direct Object Reference detected.'),
                remediation="Implement proper authorization checks. Verify user permissions on all sensitive operations.",
                request=f"URL: {vuln.get('url', 'N/A')}\nMethod: {vuln.get('method', 'GET')}",
                response="Access control check performed",
                references=[
                    {
                        "title": "OWASP IDOR",
                        "url": "https://owasp.org/www-community/attacks/Insecure_Direct_Object_References"
                    }
                ],
                classifications=["CWE-639"]
            )
    
    def extract_crawl_issues(self, crawl_results):
        """Extract crawl info (informational)."""
        if not crawl_results or 'pages' not in crawl_results:
            return
        
        # Add informational issues about discovered endpoints
        pages_count = len(crawl_results.get('pages', []))
        forms_count = len(crawl_results.get('forms', []))
        
        if pages_count > 0:
            self.add_issue(
                title=f"Information: {pages_count} Pages Discovered",
                severity="Info",
                confidence="Firm",
                host=self.target_url,
                path="/",
                description=f"Web crawler discovered {pages_count} unique pages and {forms_count} forms during reconnaissance.",
                remediation="Review discovered pages for sensitive information exposure.",
                request="Crawling results",
                response=f"Pages: {pages_count}, Forms: {forms_count}",
                classifications=["CWE-200"]
            )
    
    def build_json_report(self):
        """Build JSON report in the format expected by the template."""
        # Calculate totals
        totals = {
            "total": len(self.issues),
            "high": len([i for i in self.issues if i["severity"].lower() == "high"]),
            "medium": len([i for i in self.issues if i["severity"].lower() == "medium"]),
            "low": len([i for i in self.issues if i["severity"].lower() == "low"]),
            "info": len([i for i in self.issues if i["severity"].lower() == "info"])
        }
        
        report = {
            "title": f"WebScanPro Security Report - {self.target_url}",
            "generated_at": self.timestamp,
            "scanner_version": "WebScanPro v1.0.0",
            "host": self.target_url,
            "path": "/",
            "totals": totals,
            "issues": self.issues
        }
        
        return report
    
    def save_json(self, output_file):
        """Save JSON report."""
        report = self.build_json_report()
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)
        return output_file


def run_comprehensive_scan(url, verbose=False, depth=2):
    """Run all scanners and collect results."""
    print("\n" + "="*60)
    print("[*] WebScanPro - Comprehensive Security Scan")
    print(f"[*] Target: {url}")
    print("="*60 + "\n")
    
    all_results = {}
    
    try:
        # 1. Crawler
        print("[*] Phase 1: Web Crawling")
        crawler = WebCrawler(url)
        crawl_results = crawler.crawl(max_depth=depth)
        all_results['crawler'] = crawl_results
        print(f"    ✓ Found {len(crawl_results.get('pages', []))} pages")
        
        # 2. SQL Injection
        print("[*] Phase 2: SQL Injection Testing")
        sqli = SQLiScanner(url, verbose=verbose)
        sqli_results = sqli.test_vulnerabilities(crawl_results)
        all_results['sql_injection'] = sqli_results
        print(f"    ✓ Checked {len(sqli_results.get('vulnerabilities', []))} potential SQL injection points")
        
        # 3. XSS
        print("[*] Phase 3: XSS Vulnerability Testing")
        xss = XSSScanner(url, verbose=verbose)
        xss_results = xss.test_vulnerabilities(crawl_results)
        all_results['xss'] = xss_results
        print(f"    ✓ Checked {len(xss_results.get('vulnerabilities', []))} potential XSS injection points")
        
        # 4. Authentication
        print("[*] Phase 4: Authentication Testing")
        auth = AuthTester(url, verbose=verbose)
        auth_results = auth.run_tests(crawl_results)
        all_results['authentication'] = auth_results
        print(f"    ✓ Tested {len(auth_results.get('vulnerabilities', []))} authentication mechanisms")
        
        # 5. IDOR
        print("[*] Phase 5: Access Control Testing")
        idor = IDORTester(url, verbose=verbose)
        idor_results = idor.run_tests(crawl_results)
        all_results['idor'] = idor_results
        print(f"    ✓ Tested {len(idor_results.get('vulnerabilities', []))} access control points")
        
        return all_results
    
    except Exception as e:
        print(f"\n[ERROR] Scan failed: {str(e)}")
        if verbose:
            import traceback
            traceback.print_exc()
        return None


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='WebScanPro - Advanced Scanning with Professional Reports',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python advanced_scan.py --url http://testphp.vulnweb.com --scan-all --report html
  python advanced_scan.py --url http://localhost/dvwa --scan-all --report pdf
  python advanced_scan.py --url http://localhost:3000 --report html --verbose
        """
    )
    
    parser.add_argument('--url', required=True, help='Target URL to scan')
    parser.add_argument('--depth', type=int, default=2, help='Crawling depth (default: 2)')
    parser.add_argument('--report', choices=['html', 'pdf', 'json'], default='html',
                       help='Report format (default: html)')
    parser.add_argument('--output', help='Custom output filename (default: auto-generated)')
    parser.add_argument('--verbose', action='store_true', help='Verbose output')
    parser.add_argument('--scan-all', action='store_true', help='Run all scans (required)')
    
    args = parser.parse_args()
    
    if not args.scan_all:
        print("[ERROR] Use --scan-all to run comprehensive scanning")
        return 1
    
    # Run comprehensive scan
    scan_results = run_comprehensive_scan(args.url, args.verbose, args.depth)
    if not scan_results:
        return 1
    
    # Build professional report
    print("\n[*] Building professional report...")
    builder = AdvancedReportBuilder(args.url)
    
    # Extract all issues
    builder.extract_crawl_issues(scan_results.get('crawler'))
    builder.extract_sqli_issues(scan_results.get('sql_injection'))
    builder.extract_xss_issues(scan_results.get('xss'))
    builder.extract_auth_issues(scan_results.get('authentication'))
    builder.extract_idor_issues(scan_results.get('idor'))
    
    # Generate timestamp for output
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Save JSON intermediate
    json_file = f"reports/scan_results_{timestamp}.json"
    builder.save_json(json_file)
    print(f"    ✓ Saved JSON report: {json_file}")
    
    # Generate professional HTML report using Jinja2 generator
    if args.report in ['html', 'pdf']:
        output_filename = args.output or f"security_report_{timestamp}.html"
        cmd = [
            sys.executable,
            "scripts/generate_report.py",
            json_file,
            "--output", output_filename
        ]
        
        if args.report == 'pdf':
            cmd.append("--pdf")
        
        print(f"\n[*] Generating {args.report.upper()} report...")
        result = subprocess.run(cmd, capture_output=True, text=True)
        
        if result.returncode == 0:
            print(f"    ✓ Report generated successfully!")
            dist_path = f"dist/{output_filename}"
            print(f"    📄 HTML: {dist_path}")
            if args.report == 'pdf':
                print(f"    📄 PDF: {dist_path.replace('.html', '.pdf')}")
        else:
            print(f"[ERROR] Report generation failed: {result.stderr}")
            return 1
    
    print("\n" + "="*60)
    print("[✓] Scan and report generation completed!")
    print("="*60)
    return 0


if __name__ == '__main__':
    sys.exit(main())
