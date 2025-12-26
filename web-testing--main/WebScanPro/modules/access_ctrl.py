"""
WebScanPro - Access Control Testing Module (IDOR)
Author: [Your Name]
Date: December 2025

This module tests for Insecure Direct Object Reference (IDOR) vulnerabilities
and access control issues.

Features:
- IDOR detection in URLs
- Horizontal privilege escalation testing
- Vertical privilege escalation testing
- Parameter tampering detection
- Missing function-level access control
"""

import requests
import re
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse
import time
import json


class IDORTester:
    """IDOR and access control vulnerability tester."""
    
    def __init__(self, target_url, timeout=10, verbose=False):
        """
        Initialize the IDOR tester.
        
        Args:
            target_url (str): The target URL
            timeout (int): Request timeout in seconds
            verbose (bool): Enable verbose output
        """
        self.target_url = target_url.rstrip('/')
        self.domain = urlparse(target_url).netloc
        self.timeout = timeout
        self.verbose = verbose
        self.vulnerabilities = []
        
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'WebScanPro/1.0 IDOR Tester'
        })
    
    def log(self, message):
        """Print verbose log messages."""
        if self.verbose:
            print(message)
    
    def find_id_parameters(self, url):
        """
        Find potential ID parameters in a URL.
        
        Args:
            url (str): URL to analyze
            
        Returns:
            list: List of (param_name, param_value) tuples that look like IDs
        """
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        id_params = []
        
        # Parameter names that commonly contain IDs
        id_indicators = ['id', 'user', 'account', 'profile', 'doc', 'file', 
                        'item', 'product', 'order', 'invoice', 'ticket']
        
        for param_name, param_values in params.items():
            param_lower = param_name.lower()
            
            # Check if parameter name suggests it's an ID
            if any(indicator in param_lower for indicator in id_indicators):
                for value in param_values:
                    # Check if value looks like an ID (numeric or UUID-like)
                    if value.isdigit() or re.match(r'^[a-f0-9-]{32,}$', value, re.I):
                        id_params.append((param_name, value))
        
        return id_params
    
    def test_horizontal_escalation(self, url, param_name, original_value):
        """
        Test for horizontal privilege escalation (accessing other users' data).
        
        Args:
            url (str): Target URL
            param_name (str): Parameter name to test
            original_value (str): Original parameter value
            
        Returns:
            list: Found vulnerabilities
        """
        found_vulns = []
        
        self.log(f"[*] Testing horizontal escalation: {param_name}={original_value}")
        
        # Get original response
        try:
            original_response = self.session.get(url, timeout=self.timeout)
            original_status = original_response.status_code
            original_length = len(original_response.text)
            
            if original_status != 200:
                self.log(f"    Original request failed with status {original_status}")
                return found_vulns
            
            # Generate test values
            test_values = self._generate_test_ids(original_value)
            
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            
            for test_value in test_values[:5]:  # Limit to 5 attempts
                # Modify parameter
                params[param_name] = [test_value]
                new_query = urlencode(params, doseq=True)
                test_url = urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    parsed.params, new_query, ''
                ))
                
                self.log(f"    Testing with: {param_name}={test_value}")
                
                # Make request
                test_response = self.session.get(test_url, timeout=self.timeout)
                
                # Check if we got successful response with different data
                if test_response.status_code == 200:
                    test_length = len(test_response.text)
                    
                    # If response is significantly different, might be IDOR
                    length_diff = abs(test_length - original_length) / original_length
                    
                    if length_diff > 0.1:  # More than 10% difference
                        # Check if it's actually different content, not error page
                        if not self._is_error_page(test_response.text):
                            vuln = {
                                'type': 'IDOR - Horizontal Privilege Escalation',
                                'url': url,
                                'parameter': param_name,
                                'original_value': original_value,
                                'test_value': test_value,
                                'severity': 'High',
                                'description': f'Accessing {param_name}={test_value} returns different valid data'
                            }
                            found_vulns.append(vuln)
                            print(f"[!] Potential IDOR found: {param_name}={test_value}")
                            break  # Stop after first finding
                
                time.sleep(0.5)  # Rate limiting
                
        except requests.exceptions.RequestException as e:
            self.log(f"[ERROR] Request failed: {str(e)}")
        
        return found_vulns
    
    def _generate_test_ids(self, original_value):
        """
        Generate test ID values based on original value.
        
        Args:
            original_value (str): Original ID value
            
        Returns:
            list: Test values to try
        """
        test_values = []
        
        if original_value.isdigit():
            # Numeric ID - try adjacent values
            original_int = int(original_value)
            test_values.extend([
                str(original_int - 1),
                str(original_int + 1),
                str(original_int - 10),
                str(original_int + 10),
                '1',
                '999',
            ])
        else:
            # String/UUID ID - try simple variations
            test_values.extend([
                '1',
                '2',
                '100',
                'admin',
                'test'
            ])
        
        return test_values
    
    def _is_error_page(self, response_text):
        """
        Check if response looks like an error page.
        
        Args:
            response_text (str): Response body
            
        Returns:
            bool: True if looks like error page
        """
        error_indicators = [
            'not found', '404', 'error', 'invalid',
            'access denied', 'unauthorized', 'forbidden',
            'does not exist', 'no data', 'not available'
        ]
        
        response_lower = response_text.lower()
        return any(indicator in response_lower for indicator in error_indicators)
    
    def test_path_traversal(self, url):
        """
        Test for path traversal vulnerabilities in file/directory parameters.
        
        Args:
            url (str): Target URL
            
        Returns:
            list: Found vulnerabilities
        """
        found_vulns = []
        
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        # Path traversal payloads
        traversal_payloads = [
            '../../../etc/passwd',
            '..\\..\\..\\windows\\win.ini',
            '....//....//....//etc/passwd',
            '%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd',
        ]
        
        # Look for file/path parameters
        file_params = []
        for param_name in params.keys():
            param_lower = param_name.lower()
            if any(word in param_lower for word in ['file', 'path', 'doc', 'page', 'dir']):
                file_params.append(param_name)
        
        for param_name in file_params:
            self.log(f"[*] Testing path traversal: {param_name}")
            
            for payload in traversal_payloads:
                test_params = params.copy()
                test_params[param_name] = [payload]
                
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    parsed.params, new_query, ''
                ))
                
                try:
                    response = self.session.get(test_url, timeout=self.timeout)
                    
                    # Check for signs of successful traversal
                    if response.status_code == 200:
                        response_text = response.text
                        
                        # Linux indicators
                        if 'root:' in response_text and '/bin/' in response_text:
                            vuln = {
                                'type': 'Path Traversal',
                                'url': url,
                                'parameter': param_name,
                                'payload': payload,
                                'severity': 'Critical',
                                'description': 'Successfully read /etc/passwd file'
                            }
                            found_vulns.append(vuln)
                            print(f"[!] Path traversal found: {param_name}")
                            break
                        
                        # Windows indicators
                        if '[fonts]' in response_text.lower() or '[extensions]' in response_text.lower():
                            vuln = {
                                'type': 'Path Traversal',
                                'url': url,
                                'parameter': param_name,
                                'payload': payload,
                                'severity': 'Critical',
                                'description': 'Successfully read win.ini file'
                            }
                            found_vulns.append(vuln)
                            print(f"[!] Path traversal found: {param_name}")
                            break
                    
                    time.sleep(0.3)
                    
                except requests.exceptions.RequestException as e:
                    self.log(f"[ERROR] Request failed: {str(e)}")
        
        return found_vulns
    
    def test_forced_browsing(self, crawl_results):
        """
        Test for missing function-level access control (forced browsing).
        
        Args:
            crawl_results (dict): Crawler results with discovered URLs
            
        Returns:
            list: Found vulnerabilities
        """
        found_vulns = []
        
        print("[*] Testing for missing function-level access control...")
        
        if not crawl_results or 'discovered_links' not in crawl_results:
            print("    [!] No crawler results provided")
            return found_vulns
        
        # Sensitive paths to test
        sensitive_paths = [
            '/admin', '/administrator', '/admin.php', '/admin/',
            '/dashboard', '/panel', '/control',
            '/config', '/configuration', '/settings',
            '/api', '/api/admin', '/api/users',
            '/backup', '/backups', '/backup.sql',
            '/upload', '/uploads', '/files',
            '/debug', '/dev', '/test',
        ]
        
        for path in sensitive_paths:
            test_url = urljoin(self.target_url, path)
            self.log(f"    Testing: {test_url}")
            
            try:
                response = self.session.get(test_url, timeout=self.timeout)
                
                # Check if accessible
                if response.status_code == 200:
                    # Check if it's a real page (not error)
                    if not self._is_error_page(response.text) and len(response.text) > 500:
                        vuln = {
                            'type': 'Missing Function Level Access Control',
                            'url': test_url,
                            'severity': 'High',
                            'description': f'Sensitive path accessible: {path}'
                        }
                        found_vulns.append(vuln)
                        print(f"    [!] Accessible: {test_url}")
                
                time.sleep(0.3)
                
            except requests.exceptions.RequestException as e:
                self.log(f"[ERROR] Request failed: {str(e)}")
        
        return found_vulns
    
    def run_tests(self, crawl_results=None):
        """
        Run all IDOR and access control tests.
        
        Args:
            crawl_results (dict): Results from crawler
            
        Returns:
            dict: Test results
        """
        print("\n" + "=" * 60)
        print("IDOR & ACCESS CONTROL TESTER")
        print("=" * 60)
        print(f"Target: {self.target_url}")
        print("-" * 60)
        
        # Test URLs with ID parameters
        if crawl_results and 'discovered_links' in crawl_results:
            tested_params = set()
            
            for link in crawl_results['discovered_links']:
                id_params = self.find_id_parameters(link)
                
                for param_name, param_value in id_params:
                    param_key = f"{param_name}:{param_value}"
                    
                    if param_key not in tested_params:
                        tested_params.add(param_key)
                        
                        # Test horizontal escalation
                        vulns = self.test_horizontal_escalation(link, param_name, param_value)
                        self.vulnerabilities.extend(vulns)
                        
                        # Test path traversal if looks like file parameter
                        if any(word in param_name.lower() for word in ['file', 'path', 'doc']):
                            vulns = self.test_path_traversal(link)
                            self.vulnerabilities.extend(vulns)
        
        # Test forced browsing
        vulns = self.test_forced_browsing(crawl_results)
        self.vulnerabilities.extend(vulns)
        
        # Prepare results
        results = {
            'target': self.target_url,
            'scan_type': 'IDOR & Access Control',
            'vulnerabilities_found': len(self.vulnerabilities),
            'vulnerabilities': self.vulnerabilities
        }
        
        print("-" * 60)
        print(f"[✓] IDOR tests complete!")
        print(f"[✓] Vulnerabilities found: {len(self.vulnerabilities)}")
        print("=" * 60)
        
        return results


def main():
    """Example usage of the IDOR Tester."""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python access_ctrl.py <target_url> [crawl_results.json]")
        print("Example: python access_ctrl.py http://testphp.vulnweb.com")
        sys.exit(1)
    
    target_url = sys.argv[1]
    
    # Load crawler results if provided
    crawl_results = None
    if len(sys.argv) > 2:
        try:
            with open(sys.argv[2], 'r') as f:
                crawl_results = json.load(f)
        except Exception as e:
            print(f"[ERROR] Failed to load crawler results: {e}")
    
    # Run IDOR tester
    tester = IDORTester(target_url, verbose=True)
    results = tester.run_tests(crawl_results)
    
    # Save results
    output_file = 'reports/idor_results.json'
    with open(output_file, 'w') as f:
        json.dump(results, f, indent=4)
    print(f"\n[✓] Results saved to {output_file}")


if __name__ == "__main__":
    main()
