"""
WebScanPro - Web Crawler Module
Author: [Your Name]
Date: December 2025

This module provides functionality to crawl a target website and discover:
- All internal links within the same domain
- HTML forms and their input fields
- Form metadata for vulnerability testing

The crawler outputs structured JSON data that can be consumed by other
security testing modules (SQLi, XSS, etc.)
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import json
import time


class WebCrawler:
    """
    A web crawler that discovers links and forms on a target website.
    
    Attributes:
        base_url (str): The starting URL to crawl
        domain (str): The domain to restrict crawling to (internal links only)
        visited_urls (set): Set of URLs that have been crawled
        discovered_links (set): Set of all discovered internal links
        discovered_forms (list): List of all discovered forms with metadata
        session (requests.Session): HTTP session for making requests
        max_depth (int): Maximum crawling depth
    """
    
    def __init__(self, base_url, timeout=10):
        """
        Initialize the WebCrawler.
        
        Args:
            base_url (str): The target URL to start crawling from
            timeout (int): Request timeout in seconds (default: 10)
        """
        self.base_url = base_url.rstrip('/')
        self.domain = urlparse(base_url).netloc
        self.visited_urls = set()
        self.discovered_links = set()
        self.discovered_forms = []
        self.timeout = timeout
        
        # Create a session for efficient HTTP requests
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'WebScanPro/1.0 (Security Scanner)'
        })
    
    def is_valid_url(self, url):
        """
        Check if a URL is valid and belongs to the target domain.
        
        Args:
            url (str): The URL to validate
            
        Returns:
            bool: True if URL is valid and internal, False otherwise
        """
        parsed = urlparse(url)
        
        # Check if it's an internal link (same domain)
        if parsed.netloc and parsed.netloc != self.domain:
            return False
        
        # Ignore certain file types and fragments
        excluded_extensions = ['.jpg', '.jpeg', '.png', '.gif', '.pdf', '.zip', 
                              '.css', '.js', '.ico', '.svg', '.woff', '.ttf']
        
        if any(url.lower().endswith(ext) for ext in excluded_extensions):
            return False
        
        return True
    
    def get_page_content(self, url):
        """
        Fetch the HTML content of a page.
        
        Args:
            url (str): The URL to fetch
            
        Returns:
            str: HTML content of the page, or None if request fails
        """
        try:
            response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            response.raise_for_status()
            
            # Only process HTML content
            content_type = response.headers.get('Content-Type', '')
            if 'text/html' in content_type:
                return response.text
            
        except requests.exceptions.RequestException as e:
            print(f"[ERROR] Failed to fetch {url}: {str(e)}")
        
        return None
    
    def extract_links(self, html, current_url):
        """
        Extract all links from HTML content.
        
        Args:
            html (str): HTML content to parse
            current_url (str): The URL of the current page (for resolving relative URLs)
            
        Returns:
            set: Set of discovered internal links
        """
        soup = BeautifulSoup(html, 'html.parser')
        links = set()
        
        # Find all <a> tags with href attributes
        for anchor in soup.find_all('a', href=True):
            href = anchor.get('href')
            
            # Resolve relative URLs to absolute URLs
            absolute_url = urljoin(current_url, href)
            
            # Remove URL fragments (#section)
            absolute_url = absolute_url.split('#')[0]
            
            # Validate and add to set
            if self.is_valid_url(absolute_url):
                links.add(absolute_url)
        
        return links
    
    def extract_forms(self, html, current_url):
        """
        Extract all forms and their input fields from HTML content.
        
        Args:
            html (str): HTML content to parse
            current_url (str): The URL where the form was found
            
        Returns:
            list: List of form dictionaries with metadata
        """
        soup = BeautifulSoup(html, 'html.parser')
        forms = []
        
        # Find all <form> tags
        for form_index, form in enumerate(soup.find_all('form')):
            form_data = {
                'url': current_url,
                'form_index': form_index,
                'method': form.get('method', 'get').lower(),
                'action': urljoin(current_url, form.get('action', current_url)),
                'inputs': []
            }
            
            # Extract all input fields
            for input_field in form.find_all(['input', 'textarea', 'select']):
                input_data = {
                    'name': input_field.get('name', ''),
                    'type': input_field.get('type', 'text').lower(),
                    'value': input_field.get('value', ''),
                    'tag': input_field.name
                }
                
                # For select elements, get options
                if input_field.name == 'select':
                    options = [opt.get('value', opt.text) for opt in input_field.find_all('option')]
                    input_data['options'] = options
                
                # Only add inputs with names (needed for form submission)
                if input_data['name']:
                    form_data['inputs'].append(input_data)
            
            # Only add forms that have input fields
            if form_data['inputs']:
                forms.append(form_data)
        
        return forms
    
    def crawl_page(self, url, current_depth, max_depth):
        """
        Crawl a single page and extract links and forms.
        
        Args:
            url (str): The URL to crawl
            current_depth (int): Current crawling depth
            max_depth (int): Maximum depth to crawl
        """
        # Stop if max depth reached or already visited
        if current_depth > max_depth or url in self.visited_urls:
            return
        
        print(f"[INFO] Crawling [{current_depth}/{max_depth}]: {url}")
        self.visited_urls.add(url)
        
        # Fetch page content
        html = self.get_page_content(url)
        if not html:
            return
        
        # Extract and process links
        links = self.extract_links(html, url)
        self.discovered_links.update(links)
        
        # Extract forms
        forms = self.extract_forms(html, url)
        self.discovered_forms.extend(forms)
        
        # Recursively crawl discovered links
        for link in links:
            if link not in self.visited_urls:
                time.sleep(0.5)  # Be polite - add delay between requests
                self.crawl_page(link, current_depth + 1, max_depth)
    
    def crawl(self, max_depth=2):
        """
        Start the crawling process from the base URL.
        
        Args:
            max_depth (int): Maximum depth to crawl (default: 2)
            
        Returns:
            dict: Crawling results with links and forms
        """
        print(f"[*] Starting crawl of {self.base_url}")
        print(f"[*] Max depth: {max_depth}")
        print("-" * 60)
        
        # Start crawling from base URL
        self.crawl_page(self.base_url, 0, max_depth)
        
        # Prepare results
        results = {
            'target': self.base_url,
            'domain': self.domain,
            'crawl_depth': max_depth,
            'statistics': {
                'pages_crawled': len(self.visited_urls),
                'links_discovered': len(self.discovered_links),
                'forms_discovered': len(self.discovered_forms)
            },
            'visited_urls': sorted(list(self.visited_urls)),
            'discovered_links': sorted(list(self.discovered_links)),
            'discovered_forms': self.discovered_forms
        }
        
        print("-" * 60)
        print(f"[✓] Crawling complete!")
        print(f"[✓] Pages crawled: {results['statistics']['pages_crawled']}")
        print(f"[✓] Links discovered: {results['statistics']['links_discovered']}")
        print(f"[✓] Forms discovered: {results['statistics']['forms_discovered']}")
        
        return results
    
    def save_results(self, results, filename='crawl_results.json'):
        """
        Save crawling results to a JSON file.
        
        Args:
            results (dict): Crawling results to save
            filename (str): Output filename (default: crawl_results.json)
        """
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=4, ensure_ascii=False)
            print(f"[✓] Results saved to {filename}")
        except Exception as e:
            print(f"[ERROR] Failed to save results: {str(e)}")


def main():
    """
    Example usage of the WebCrawler class.
    This can be used for standalone testing of the crawler module.
    """
    import sys
    
    # Check if URL is provided
    if len(sys.argv) < 2:
        print("Usage: python crawler.py <target_url> [max_depth]")
        print("Example: python crawler.py http://testphp.vulnweb.com 2")
        sys.exit(1)
    
    target_url = sys.argv[1]
    max_depth = int(sys.argv[2]) if len(sys.argv) > 2 else 2
    
    # Create crawler instance and start crawling
    crawler = WebCrawler(target_url)
    results = crawler.crawl(max_depth=max_depth)
    
    # Save results to JSON file
    crawler.save_results(results, 'reports/crawl_results.json')
    
    # Display form summary
    if results['discovered_forms']:
        print("\n" + "=" * 60)
        print("DISCOVERED FORMS SUMMARY")
        print("=" * 60)
        for idx, form in enumerate(results['discovered_forms'], 1):
            print(f"\nForm #{idx}")
            print(f"  URL: {form['url']}")
            print(f"  Method: {form['method'].upper()}")
            print(f"  Action: {form['action']}")
            print(f"  Inputs: {len(form['inputs'])}")
            for inp in form['inputs']:
                print(f"    - {inp['name']} ({inp['type']})")


if __name__ == "__main__":
    main()
