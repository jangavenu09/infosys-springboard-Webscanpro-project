"""
WebScanPro - Authentication Testing Module
Author: [Your Name]
Date: December 2025

This module tests authentication mechanisms and session management.

Features:
- Default credential testing
- Weak password detection
- Session management testing
- Session fixation detection
- Authentication bypass attempts
- Rate limiting/brute force protection testing
"""

import requests
import time
import hashlib
from urllib.parse import urljoin, urlparse


class AuthTester:
    """Authentication and session management tester."""
    
    # Common default credentials
    DEFAULT_CREDENTIALS = [
        ('admin', 'admin'),
        ('admin', 'password'),
        ('admin', '123456'),
        ('administrator', 'administrator'),
        ('root', 'root'),
        ('root', 'password'),
        ('user', 'user'),
        ('test', 'test'),
        ('guest', 'guest'),
        ('demo', 'demo'),
    ]
    
    # Common weak passwords
    WEAK_PASSWORDS = [
        'password', '123456', '12345678', 'qwerty', 'abc123',
        'password123', 'admin123', 'letmein', 'welcome', '111111'
    ]
    
    def __init__(self, target_url, timeout=10, verbose=False):
        """
        Initialize the authentication tester.
        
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
            'User-Agent': 'WebScanPro/1.0 Auth Tester'
        })
    
    def log(self, message):
        """Print verbose log messages."""
        if self.verbose:
            print(message)
    
    def test_default_credentials(self, login_url, username_field, password_field, 
                                 submit_url=None, method='POST'):
        """
        Test for default credentials on a login form.
        
        Args:
            login_url (str): URL of the login page
            username_field (str): Name of the username input field
            password_field (str): Name of the password input field
            submit_url (str): URL to submit credentials (defaults to login_url)
            method (str): HTTP method (POST or GET)
            
        Returns:
            list: Found vulnerabilities
        """
        if not submit_url:
            submit_url = login_url
        
        found_vulns = []
        
        print(f"\n[*] Testing default credentials on: {login_url}")
        self.log(f"    Username field: {username_field}")
        self.log(f"    Password field: {password_field}")
        
        for username, password in self.DEFAULT_CREDENTIALS:
            self.log(f"    Trying: {username}:{password}")
            
            credentials = {
                username_field: username,
                password_field: password
            }
            
            try:
                if method.upper() == 'POST':
                    response = self.session.post(
                        submit_url,
                        data=credentials,
                        timeout=self.timeout,
                        allow_redirects=True
                    )
                else:
                    response = self.session.get(
                        submit_url,
                        params=credentials,
                        timeout=self.timeout,
                        allow_redirects=True
                    )
                
                # Check for successful login indicators
                if self._check_successful_login(response, username):
                    vuln = {
                        'type': 'Default Credentials',
                        'url': login_url,
                        'username': username,
                        'password': password,
                        'severity': 'Critical',
                        'description': f'Default credentials work: {username}:{password}'
                    }
                    found_vulns.append(vuln)
                    print(f"[!] Default credentials found: {username}:{password}")
                
                time.sleep(1)  # Rate limiting
                
            except requests.exceptions.RequestException as e:
                self.log(f"[ERROR] Request failed: {str(e)}")
        
        if not found_vulns:
            print("    [✓] No default credentials found")
        
        return found_vulns
    
    def _check_successful_login(self, response, username):
        """
        Check if login was successful based on response.
        
        Args:
            response: HTTP response object
            username: Username that was tested
            
        Returns:
            bool: True if login appears successful
        """
        response_text = response.text.lower()
        url = response.url.lower()
        
        # Positive indicators
        success_indicators = [
            'welcome', 'dashboard', 'logout', 'profile',
            f'welcome {username}', 'logged in', 'successfully'
        ]
        
        # Negative indicators
        failure_indicators = [
            'invalid', 'incorrect', 'failed', 'error',
            'wrong', 'denied', 'login', 'sign in'
        ]
        
        # Check URL for success patterns
        if any(word in url for word in ['dashboard', 'home', 'profile', 'welcome']):
            return True
        
        # Count positive vs negative indicators
        success_count = sum(1 for word in success_indicators if word in response_text)
        failure_count = sum(1 for word in failure_indicators if word in response_text)
        
        # If we see logout button, likely logged in
        if 'logout' in response_text or 'log out' in response_text:
            return True
        
        return success_count > failure_count and success_count > 0
    
    def test_session_management(self, login_url, username_field, password_field,
                               test_username, test_password):
        """
        Test session management security.
        
        Args:
            login_url (str): URL of login page
            username_field (str): Username field name
            password_field (str): Password field name
            test_username (str): Valid test username
            test_password (str): Valid test password
            
        Returns:
            list: Found vulnerabilities
        """
        found_vulns = []
        
        print(f"\n[*] Testing session management...")
        
        try:
            # Get initial session
            session1 = requests.Session()
            response1 = session1.get(login_url, timeout=self.timeout)
            cookies_before = session1.cookies.get_dict()
            
            self.log(f"    Cookies before login: {cookies_before}")
            
            # Login
            credentials = {
                username_field: test_username,
                password_field: test_password
            }
            
            response2 = session1.post(login_url, data=credentials, timeout=self.timeout)
            cookies_after = session1.cookies.get_dict()
            
            self.log(f"    Cookies after login: {cookies_after}")
            
            # Check for session fixation vulnerability
            if cookies_before and cookies_after:
                # Check if session ID changed after login
                common_cookies = set(cookies_before.keys()) & set(cookies_after.keys())
                unchanged_session = any(
                    cookies_before.get(key) == cookies_after.get(key)
                    for key in common_cookies
                    if 'session' in key.lower() or 'sess' in key.lower()
                )
                
                if unchanged_session:
                    vuln = {
                        'type': 'Session Fixation',
                        'url': login_url,
                        'severity': 'High',
                        'description': 'Session ID does not change after authentication'
                    }
                    found_vulns.append(vuln)
                    print("    [!] Possible session fixation vulnerability detected")
                else:
                    print("    [✓] Session ID changes after login")
            
            # Check for HTTPOnly and Secure flags
            for cookie_name, cookie_value in cookies_after.items():
                cookie_obj = session1.cookies.get(cookie_name)
                
                if cookie_obj and ('session' in cookie_name.lower() or 'sess' in cookie_name.lower()):
                    if not getattr(cookie_obj, 'secure', False):
                        vuln = {
                            'type': 'Insecure Cookie',
                            'url': login_url,
                            'cookie': cookie_name,
                            'severity': 'Medium',
                            'description': f'Session cookie "{cookie_name}" missing Secure flag'
                        }
                        found_vulns.append(vuln)
                        print(f"    [!] Cookie '{cookie_name}' missing Secure flag")
                    
                    if not getattr(cookie_obj, 'has_nonstandard_attr', lambda x: False)('HttpOnly'):
                        vuln = {
                            'type': 'Insecure Cookie',
                            'url': login_url,
                            'cookie': cookie_name,
                            'severity': 'Medium',
                            'description': f'Session cookie "{cookie_name}" missing HttpOnly flag'
                        }
                        found_vulns.append(vuln)
                        print(f"    [!] Cookie '{cookie_name}' missing HttpOnly flag")
            
        except requests.exceptions.RequestException as e:
            self.log(f"[ERROR] Session test failed: {str(e)}")
        
        return found_vulns
    
    def test_brute_force_protection(self, login_url, username_field, password_field,
                                   test_username='admin', attempts=10):
        """
        Test if brute force protection is in place.
        
        Args:
            login_url (str): URL of login page
            username_field (str): Username field name
            password_field (str): Password field name
            test_username (str): Username to test with
            attempts (int): Number of attempts to make
            
        Returns:
            list: Found vulnerabilities
        """
        found_vulns = []
        
        print(f"\n[*] Testing brute force protection...")
        print(f"    Making {attempts} login attempts...")
        
        response_times = []
        blocked = False
        
        try:
            for i in range(attempts):
                credentials = {
                    username_field: test_username,
                    password_field: f'wrongpassword{i}'
                }
                
                start_time = time.time()
                response = self.session.post(
                    login_url,
                    data=credentials,
                    timeout=self.timeout
                )
                end_time = time.time()
                
                response_times.append(end_time - start_time)
                
                # Check for rate limiting or CAPTCHA
                response_text = response.text.lower()
                if any(word in response_text for word in ['captcha', 'blocked', 'too many', 'rate limit']):
                    blocked = True
                    print(f"    [✓] Brute force protection detected after {i+1} attempts")
                    break
                
                time.sleep(0.5)
            
            if not blocked:
                vuln = {
                    'type': 'Missing Brute Force Protection',
                    'url': login_url,
                    'severity': 'High',
                    'description': f'No rate limiting detected after {attempts} failed login attempts'
                }
                found_vulns.append(vuln)
                print(f"    [!] No brute force protection detected after {attempts} attempts")
            
        except requests.exceptions.RequestException as e:
            self.log(f"[ERROR] Brute force test failed: {str(e)}")
        
        return found_vulns
    
    def test_password_reset(self, reset_url, email_field='email'):
        """
        Test password reset functionality for vulnerabilities.
        
        Args:
            reset_url (str): URL of password reset page
            email_field (str): Name of email input field
            
        Returns:
            list: Found vulnerabilities
        """
        found_vulns = []
        
        print(f"\n[*] Testing password reset functionality...")
        
        test_emails = [
            'test@example.com',
            'admin@example.com',
            'nonexistent@example.com'
        ]
        
        responses = []
        
        try:
            for email in test_emails:
                data = {email_field: email}
                response = self.session.post(
                    reset_url,
                    data=data,
                    timeout=self.timeout
                )
                responses.append((email, response))
                time.sleep(1)
            
            # Check for user enumeration
            response_texts = [r[1].text for r in responses]
            if len(set(response_texts)) > 1:
                vuln = {
                    'type': 'User Enumeration',
                    'url': reset_url,
                    'severity': 'Medium',
                    'description': 'Password reset reveals whether user exists'
                }
                found_vulns.append(vuln)
                print("    [!] User enumeration possible via password reset")
            else:
                print("    [✓] No user enumeration detected")
            
        except requests.exceptions.RequestException as e:
            self.log(f"[ERROR] Password reset test failed: {str(e)}")
        
        return found_vulns
    
    def run_tests(self, crawl_results=None, login_form=None, test_credentials=None):
        """
        Run all authentication tests.
        
        Args:
            crawl_results (dict): Results from crawler
            login_form (dict): Login form details if known
            test_credentials (tuple): (username, password) for session tests
            
        Returns:
            dict: Test results
        """
        print("\n" + "=" * 60)
        print("AUTHENTICATION & SESSION SECURITY TESTER")
        print("=" * 60)
        print(f"Target: {self.target_url}")
        print("-" * 60)
        
        # Try to find login forms if not provided
        if not login_form and crawl_results and 'discovered_forms' in crawl_results:
            # Look for login forms
            for form in crawl_results['discovered_forms']:
                inputs = [inp['name'].lower() for inp in form['inputs']]
                if any('user' in inp or 'email' in inp for inp in inputs) and \
                   any('pass' in inp or 'pwd' in inp for inp in inputs):
                    login_form = form
                    print(f"[*] Found potential login form at: {form['url']}")
                    break
        
        if login_form:
            # Extract field names
            username_field = next(
                (inp['name'] for inp in login_form['inputs']
                 if 'user' in inp['name'].lower() or 'email' in inp['name'].lower()),
                'username'
            )
            password_field = next(
                (inp['name'] for inp in login_form['inputs']
                 if 'pass' in inp['name'].lower() or 'pwd' in inp['name'].lower()),
                'password'
            )
            
            # Test default credentials
            vulns = self.test_default_credentials(
                login_form['url'],
                username_field,
                password_field,
                login_form['action'],
                login_form['method']
            )
            self.vulnerabilities.extend(vulns)
            
            # Test brute force protection
            vulns = self.test_brute_force_protection(
                login_form['action'],
                username_field,
                password_field
            )
            self.vulnerabilities.extend(vulns)
            
            # Test session management if test credentials provided
            if test_credentials:
                vulns = self.test_session_management(
                    login_form['action'],
                    username_field,
                    password_field,
                    test_credentials[0],
                    test_credentials[1]
                )
                self.vulnerabilities.extend(vulns)
        else:
            print("[!] No login form found. Provide login form details manually.")
        
        # Prepare results
        results = {
            'target': self.target_url,
            'scan_type': 'Authentication & Session Security',
            'vulnerabilities_found': len(self.vulnerabilities),
            'vulnerabilities': self.vulnerabilities
        }
        
        print("-" * 60)
        print(f"[✓] Authentication tests complete!")
        print(f"[✓] Vulnerabilities found: {len(self.vulnerabilities)}")
        print("=" * 60)
        
        return results


def main():
    """Example usage of the Authentication Tester."""
    import sys
    import json
    
    if len(sys.argv) < 2:
        print("Usage: python auth_test.py <target_url> [crawl_results.json]")
        print("Example: python auth_test.py http://localhost/dvwa")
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
    
    # Run authentication tester
    tester = AuthTester(target_url, verbose=True)
    results = tester.run_tests(crawl_results)
    
    # Save results
    output_file = 'reports/auth_test_results.json'
    with open(output_file, 'w') as f:
        json.dump(results, f, indent=4)
    print(f"\n[✓] Results saved to {output_file}")


if __name__ == "__main__":
    main()
