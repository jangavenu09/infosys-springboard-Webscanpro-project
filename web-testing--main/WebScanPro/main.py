"""
WebScanPro - Main Entry Point
Author: [Your Name]
Date: December 2025

Main application file that orchestrates all security testing modules.
Provides a command-line interface for running vulnerability scans.
"""

import argparse
import sys
import json
from datetime import datetime

# Import modules
from modules.crawler import WebCrawler
from modules.sql_inj import SQLiScanner
from modules.xss_scanner import XSSScanner
from modules.auth_test import AuthTester
from modules.access_ctrl import IDORTester
from modules.report_generator import ReportGenerator


def print_banner():
    """Display the application banner."""
    banner = """
    ╔══════════════════════════════════════════════════════════╗
    ║                     WebScanPro v1.0                      ║
    ║          Automated Web Security Testing Tool            ║
    ║                                                          ║
    ║  ⚠️  FOR AUTHORIZED SECURITY TESTING ONLY  ⚠️            ║
    ╚══════════════════════════════════════════════════════════╝
    """
    print(banner)


def validate_url(url):
    """
    Validate the target URL format.
    
    Args:
        url (str): URL to validate
        
    Returns:
        bool: True if valid, False otherwise
    """
    if not url.startswith(('http://', 'https://')):
        print("[ERROR] URL must start with http:// or https://")
        return False
    return True


def run_crawler(args):
    """
    Run the web crawler module.
    
    Args:
        args: Command line arguments
        
    Returns:
        dict: Crawling results
    """
    print("\n[*] Starting Web Crawler Module")
    print("=" * 60)
    
    crawler = WebCrawler(args.url)
    results = crawler.crawl(max_depth=args.depth)
    
    # Save results to JSON file
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"reports/crawl_results_{timestamp}.json"
    crawler.save_results(results, filename)
    
    return results


def run_sqli_scanner(args, crawl_results=None):
    """
    Run the SQL Injection scanner module.
    
    Args:
        args: Command line arguments
        crawl_results: Results from crawler (optional)
        
    Returns:
        dict: Scan results
    """
    scanner = SQLiScanner(args.url, verbose=args.verbose)
    results = scanner.test_vulnerabilities(crawl_results)
    return results


def run_xss_scanner(args, crawl_results=None):
    """
    Run the XSS scanner module.
    
    Args:
        args: Command line arguments
        crawl_results: Results from crawler (optional)
        
    Returns:
        dict: Scan results
    """
    scanner = XSSScanner(args.url, verbose=args.verbose)
    results = scanner.test_vulnerabilities(crawl_results)
    return results


def run_auth_tester(args, crawl_results=None):
    """
    Run the authentication testing module.
    
    Args:
        args: Command line arguments
        crawl_results: Results from crawler (optional)
        
    Returns:
        dict: Test results
    """
    tester = AuthTester(args.url, verbose=args.verbose)
    results = tester.run_tests(crawl_results)
    return results


def run_idor_tester(args, crawl_results=None):
    """
    Run the IDOR testing module.
    
    Args:
        args: Command line arguments
        crawl_results: Results from crawler (optional)
        
    Returns:
        dict: Test results
    """
    tester = IDORTester(args.url, verbose=args.verbose)
    results = tester.run_tests(crawl_results)
    return results


def generate_report(args, results):
    """
    Generate a security scan report.
    
    Args:
        args: Command line arguments
        results: Scan results to include in report
    """
    print("\n[*] Generating Security Report")
    print("=" * 60)
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    generator = ReportGenerator(results, args.url)
    
    if args.report == 'html':
        generator.generate_html_report(f'reports/security_report_{timestamp}.html')
    elif args.report == 'json':
        generator.generate_json_report(f'reports/security_report_{timestamp}.json')
    elif args.report == 'pdf':
        generator.generate_pdf_report(f'reports/security_report_{timestamp}.pdf')
    
    print("=" * 60)


def main():
    """Main application entry point."""
    print_banner()
    
    # Set up command line argument parser
    parser = argparse.ArgumentParser(
        description='WebScanPro - Automated Web Application Security Testing Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --url http://testphp.vulnweb.com --crawl
  python main.py --url http://localhost/dvwa --scan-all
  python main.py --url http://localhost:3000 --sqli --xss --report html
  
⚠️  WARNING: Only test applications you own or have permission to test!
        """
    )
    
    # Required arguments
    parser.add_argument('--url', required=True, help='Target URL to scan')
    
    # Module selection arguments
    parser.add_argument('--crawl', action='store_true', help='Run web crawler to discover pages and forms')
    parser.add_argument('--sqli', action='store_true', help='Test for SQL Injection vulnerabilities')
    parser.add_argument('--xss', action='store_true', help='Test for XSS vulnerabilities')
    parser.add_argument('--auth', action='store_true', help='Test authentication mechanisms')
    parser.add_argument('--idor', action='store_true', help='Test for IDOR vulnerabilities')
    parser.add_argument('--scan-all', action='store_true', help='Run all vulnerability tests')
    
    # Configuration arguments
    parser.add_argument('--depth', type=int, default=2, help='Crawling depth (default: 2)')
    parser.add_argument('--report', choices=['html', 'pdf', 'json'], help='Generate report in specified format')
    parser.add_argument('--verbose', action='store_true', help='Enable verbose output')
    
    # Parse arguments
    args = parser.parse_args()
    
    # Validate URL
    if not validate_url(args.url):
        sys.exit(1)
    
    print(f"\n[*] Target URL: {args.url}")
    print(f"[*] Scan started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    # If no specific module is selected, default to crawling
    if not (args.crawl or args.sqli or args.xss or args.auth or args.idor or args.scan_all):
        print("\n[!] No module specified. Running crawler by default.")
        print("[!] Use --help to see all available options.")
        args.crawl = True
    
    # Store results for potential use by other modules
    crawl_results = None
    all_results = {}
    
    try:
        # Run selected modules
        if args.crawl or args.scan_all:
            crawl_results = run_crawler(args)
            all_results['crawler'] = crawl_results
        
        if args.sqli or args.scan_all:
            sqli_results = run_sqli_scanner(args, crawl_results)
            all_results['sql_injection'] = sqli_results
        
        if args.xss or args.scan_all:
            xss_results = run_xss_scanner(args, crawl_results)
            all_results['xss'] = xss_results
        
        if args.auth or args.scan_all:
            auth_results = run_auth_tester(args, crawl_results)
            all_results['authentication'] = auth_results
        
        if args.idor or args.scan_all:
            idor_results = run_idor_tester(args, crawl_results)
            all_results['idor'] = idor_results
        
        # Generate report if requested
        if args.report:
            generate_report(args, all_results)
        
        # Print completion message
        print("\n" + "=" * 60)
        print("[✓] Scan completed successfully!")
        print(f"[✓] Completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 60)
        
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n[ERROR] An error occurred: {str(e)}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
