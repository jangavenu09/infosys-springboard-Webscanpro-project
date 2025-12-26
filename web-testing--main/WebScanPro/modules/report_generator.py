"""
WebScanPro - Report Generation Module
Author: [Your Name]
Date: December 2025

This module generates security scan reports in various formats.

Features:
- HTML report generation
- PDF report generation
- JSON export
- Summary statistics
- Vulnerability categorization by severity
"""

import json
from datetime import datetime
import os


class ReportGenerator:
    """Security scan report generator."""
    
    SEVERITY_COLORS = {
        'Critical': '#d32f2f',
        'High': '#f57c00',
        'Medium': '#fbc02d',
        'Low': '#388e3c',
        'Info': '#1976d2'
    }
    
    def __init__(self, scan_results, target_url):
        """
        Initialize the report generator.
        
        Args:
            scan_results (dict): Combined results from all scanners
            target_url (str): Target URL that was scanned
        """
        self.scan_results = scan_results
        self.target_url = target_url
        self.timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    def collect_all_vulnerabilities(self):
        """
        Collect all vulnerabilities from scan results.
        
        Returns:
            list: All vulnerabilities with their sources
        """
        all_vulns = []
        
        for scan_type, results in self.scan_results.items():
            if isinstance(results, dict) and 'vulnerabilities' in results:
                for vuln in results['vulnerabilities']:
                    vuln_copy = vuln.copy()
                    vuln_copy['scan_type'] = scan_type
                    all_vulns.append(vuln_copy)
        
        return all_vulns
    
    def calculate_statistics(self, vulnerabilities):
        """
        Calculate vulnerability statistics.
        
        Args:
            vulnerabilities (list): List of vulnerabilities
            
        Returns:
            dict: Statistics by severity and type
        """
        stats = {
            'total': len(vulnerabilities),
            'by_severity': {
                'Critical': 0,
                'High': 0,
                'Medium': 0,
                'Low': 0,
                'Info': 0
            },
            'by_type': {}
        }
        
        for vuln in vulnerabilities:
            # Count by severity
            severity = vuln.get('severity', 'Info')
            if severity in stats['by_severity']:
                stats['by_severity'][severity] += 1
            
            # Count by type
            vuln_type = vuln.get('type', 'Unknown')
            stats['by_type'][vuln_type] = stats['by_type'].get(vuln_type, 0) + 1
        
        return stats
    
    def generate_html_report(self, output_file='reports/security_report.html'):
        """
        Generate an HTML security report.
        
        Args:
            output_file (str): Path to output HTML file
            
        Returns:
            str: Path to generated report
        """
        vulnerabilities = self.collect_all_vulnerabilities()
        stats = self.calculate_statistics(vulnerabilities)
        
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WebScanPro Security Report</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }}
        
        header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px 20px;
            text-align: center;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        
        header h1 {{
            font-size: 2.5em;
            margin-bottom: 10px;
        }}
        
        header p {{
            font-size: 1.1em;
            opacity: 0.9;
        }}
        
        .info-box {{
            background: white;
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        
        .info-box h2 {{
            color: #667eea;
            margin-bottom: 15px;
            font-size: 1.5em;
        }}
        
        .info-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-top: 15px;
        }}
        
        .info-item {{
            padding: 10px;
            background: #f8f9fa;
            border-radius: 5px;
        }}
        
        .info-item strong {{
            display: block;
            color: #667eea;
            margin-bottom: 5px;
        }}
        
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        
        .stat-card {{
            background: white;
            padding: 25px;
            border-radius: 10px;
            text-align: center;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            transition: transform 0.2s;
        }}
        
        .stat-card:hover {{
            transform: translateY(-5px);
        }}
        
        .stat-number {{
            font-size: 2.5em;
            font-weight: bold;
            margin-bottom: 5px;
        }}
        
        .stat-label {{
            font-size: 0.9em;
            color: #666;
            text-transform: uppercase;
        }}
        
        .severity-critical {{ color: {self.SEVERITY_COLORS['Critical']}; }}
        .severity-high {{ color: {self.SEVERITY_COLORS['High']}; }}
        .severity-medium {{ color: {self.SEVERITY_COLORS['Medium']}; }}
        .severity-low {{ color: {self.SEVERITY_COLORS['Low']}; }}
        .severity-info {{ color: {self.SEVERITY_COLORS['Info']}; }}
        
        .vulnerability {{
            background: white;
            padding: 20px;
            margin-bottom: 15px;
            border-radius: 10px;
            border-left: 5px solid #ccc;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        
        .vulnerability.critical {{ border-left-color: {self.SEVERITY_COLORS['Critical']}; }}
        .vulnerability.high {{ border-left-color: {self.SEVERITY_COLORS['High']}; }}
        .vulnerability.medium {{ border-left-color: {self.SEVERITY_COLORS['Medium']}; }}
        .vulnerability.low {{ border-left-color: {self.SEVERITY_COLORS['Low']}; }}
        
        .vulnerability h3 {{
            color: #333;
            margin-bottom: 10px;
        }}
        
        .vulnerability-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
        }}
        
        .severity-badge {{
            display: inline-block;
            padding: 5px 15px;
            border-radius: 20px;
            color: white;
            font-weight: bold;
            font-size: 0.85em;
        }}
        
        .severity-badge.critical {{ background: {self.SEVERITY_COLORS['Critical']}; }}
        .severity-badge.high {{ background: {self.SEVERITY_COLORS['High']}; }}
        .severity-badge.medium {{ background: {self.SEVERITY_COLORS['Medium']}; }}
        .severity-badge.low {{ background: {self.SEVERITY_COLORS['Low']}; }}
        
        .vuln-details {{
            background: #f8f9fa;
            padding: 15px;
            border-radius: 5px;
            margin-top: 10px;
        }}
        
        .vuln-details p {{
            margin-bottom: 8px;
        }}
        
        .vuln-details strong {{
            color: #667eea;
        }}
        
        code {{
            background: #e9ecef;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
        }}
        
        .no-vulns {{
            text-align: center;
            padding: 60px 20px;
            background: white;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        
        .no-vulns h2 {{
            color: #388e3c;
            font-size: 2em;
            margin-bottom: 15px;
        }}
        
        footer {{
            text-align: center;
            padding: 30px 20px;
            color: #666;
            margin-top: 30px;
        }}
        
        .warning-box {{
            background: #fff3cd;
            border: 1px solid #ffc107;
            border-radius: 5px;
            padding: 15px;
            margin-bottom: 20px;
        }}
        
        .warning-box strong {{
            color: #856404;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🔒 WebScanPro Security Report</h1>
            <p>Automated Web Application Security Testing</p>
        </header>
        
        <div class="info-box">
            <h2>📋 Scan Information</h2>
            <div class="info-grid">
                <div class="info-item">
                    <strong>Target URL</strong>
                    {self.target_url}
                </div>
                <div class="info-item">
                    <strong>Scan Date</strong>
                    {self.timestamp}
                </div>
                <div class="info-item">
                    <strong>Total Vulnerabilities</strong>
                    {stats['total']}
                </div>
                <div class="info-item">
                    <strong>Scan Types</strong>
                    {len(self.scan_results)}
                </div>
            </div>
        </div>
        
        <h2 style="margin-bottom: 20px; color: #667eea;">📊 Vulnerability Statistics</h2>
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-number severity-critical">{stats['by_severity']['Critical']}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card">
                <div class="stat-number severity-high">{stats['by_severity']['High']}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card">
                <div class="stat-number severity-medium">{stats['by_severity']['Medium']}</div>
                <div class="stat-label">Medium</div>
            </div>
            <div class="stat-card">
                <div class="stat-number severity-low">{stats['by_severity']['Low']}</div>
                <div class="stat-label">Low</div>
            </div>
        </div>
        
        <h2 style="margin-bottom: 20px; color: #667eea;">🔍 Detected Vulnerabilities</h2>
        
        {''.join(self._generate_vulnerability_html(vuln) for vuln in vulnerabilities) if vulnerabilities else '''
        <div class="no-vulns">
            <h2>✅ No Vulnerabilities Detected!</h2>
            <p>The security scan did not identify any obvious vulnerabilities.</p>
            <p style="margin-top: 10px; color: #666;">Note: This does not guarantee the application is 100% secure.</p>
        </div>
        '''}
        
        <div class="warning-box">
            <strong>⚠️ Important:</strong> This report is generated by automated tools and may contain false positives. 
            Manual verification is recommended for all findings. Always obtain proper authorization before testing any system.
        </div>
        
        <footer>
            <p><strong>WebScanPro</strong> - Automated Web Security Testing Tool</p>
            <p>Generated on {self.timestamp}</p>
        </footer>
    </div>
</body>
</html>"""
        
        # Ensure reports directory exists
        os.makedirs(os.path.dirname(output_file), exist_ok=True)
        
        # Write HTML file
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html)
        
        print(f"[✓] HTML report generated: {output_file}")
        return output_file
    
    def _generate_vulnerability_html(self, vuln):
        """Generate HTML for a single vulnerability."""
        severity = vuln.get('severity', 'Info').lower()
        vuln_type = vuln.get('type', 'Unknown')
        description = vuln.get('description', 'No description provided')
        
        details_html = '<div class="vuln-details">'
        
        # Add relevant details
        if 'url' in vuln:
            details_html += f'<p><strong>URL:</strong> <code>{vuln["url"]}</code></p>'
        
        if 'parameter' in vuln:
            details_html += f'<p><strong>Parameter:</strong> <code>{vuln["parameter"]}</code></p>'
        
        if 'payload' in vuln:
            details_html += f'<p><strong>Payload:</strong> <code>{self._escape_html(vuln["payload"])}</code></p>'
        
        if 'method' in vuln:
            details_html += f'<p><strong>Method:</strong> {vuln["method"]}</p>'
        
        if 'context' in vuln:
            details_html += f'<p><strong>Context:</strong> {vuln["context"]}</p>'
        
        details_html += f'<p><strong>Description:</strong> {description}</p>'
        details_html += '</div>'
        
        return f'''
        <div class="vulnerability {severity}">
            <div class="vulnerability-header">
                <h3>{vuln_type}</h3>
                <span class="severity-badge {severity}">{vuln.get('severity', 'Info')}</span>
            </div>
            {details_html}
        </div>
        '''
    
    def _escape_html(self, text):
        """Escape HTML special characters."""
        return (str(text)
                .replace('&', '&amp;')
                .replace('<', '&lt;')
                .replace('>', '&gt;')
                .replace('"', '&quot;')
                .replace("'", '&#39;'))
    
    def generate_json_report(self, output_file='reports/security_report.json'):
        """
        Generate a JSON security report.
        
        Args:
            output_file (str): Path to output JSON file
            
        Returns:
            str: Path to generated report
        """
        vulnerabilities = self.collect_all_vulnerabilities()
        stats = self.calculate_statistics(vulnerabilities)
        
        report = {
            'target': self.target_url,
            'timestamp': self.timestamp,
            'statistics': stats,
            'vulnerabilities': vulnerabilities,
            'scan_results': self.scan_results
        }
        
        # Ensure reports directory exists
        os.makedirs(os.path.dirname(output_file), exist_ok=True)
        
        # Write JSON file
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=4, ensure_ascii=False)
        
        print(f"[✓] JSON report generated: {output_file}")
        return output_file
    
    def generate_pdf_report(self, output_file='reports/security_report.pdf'):
        """
        Generate a PDF security report.
        
        Note: This is a placeholder. For full PDF generation, install reportlab:
        pip install reportlab
        
        Args:
            output_file (str): Path to output PDF file
            
        Returns:
            str: Path to generated report or None
        """
        try:
            from reportlab.lib.pagesizes import letter, A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import inch
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
            from reportlab.lib import colors
            from reportlab.lib.enums import TA_CENTER, TA_LEFT
            
            vulnerabilities = self.collect_all_vulnerabilities()
            stats = self.calculate_statistics(vulnerabilities)
            
            # Create PDF
            os.makedirs(os.path.dirname(output_file), exist_ok=True)
            doc = SimpleDocTemplate(output_file, pagesize=letter)
            story = []
            styles = getSampleStyleSheet()
            
            # Title
            title_style = ParagraphStyle(
                'CustomTitle',
                parent=styles['Heading1'],
                fontSize=24,
                textColor=colors.HexColor('#667eea'),
                spaceAfter=30,
                alignment=TA_CENTER
            )
            story.append(Paragraph("WebScanPro Security Report", title_style))
            story.append(Spacer(1, 0.3*inch))
            
            # Scan Information
            info_data = [
                ['Target URL:', self.target_url],
                ['Scan Date:', self.timestamp],
                ['Total Vulnerabilities:', str(stats['total'])],
            ]
            
            info_table = Table(info_data, colWidths=[2*inch, 4*inch])
            info_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f0f0f0')),
                ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                ('GRID', (0, 0), (-1, -1), 1, colors.grey)
            ]))
            story.append(info_table)
            story.append(Spacer(1, 0.5*inch))
            
            # Statistics
            story.append(Paragraph("Vulnerability Statistics", styles['Heading2']))
            story.append(Spacer(1, 0.2*inch))
            
            stats_data = [
                ['Severity', 'Count'],
                ['Critical', str(stats['by_severity']['Critical'])],
                ['High', str(stats['by_severity']['High'])],
                ['Medium', str(stats['by_severity']['Medium'])],
                ['Low', str(stats['by_severity']['Low'])],
            ]
            
            stats_table = Table(stats_data, colWidths=[2*inch, 1*inch])
            stats_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#667eea')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 12),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            story.append(stats_table)
            story.append(PageBreak())
            
            # Vulnerabilities
            if vulnerabilities:
                story.append(Paragraph("Detected Vulnerabilities", styles['Heading2']))
                story.append(Spacer(1, 0.3*inch))
                
                for i, vuln in enumerate(vulnerabilities, 1):
                    # Vulnerability title
                    vuln_title = f"{i}. {vuln.get('type', 'Unknown')} - {vuln.get('severity', 'Info')}"
                    story.append(Paragraph(vuln_title, styles['Heading3']))
                    
                    # Vulnerability details
                    details = []
                    if 'url' in vuln:
                        details.append(f"<b>URL:</b> {vuln['url']}")
                    if 'parameter' in vuln:
                        details.append(f"<b>Parameter:</b> {vuln['parameter']}")
                    if 'description' in vuln:
                        details.append(f"<b>Description:</b> {vuln['description']}")
                    
                    for detail in details:
                        story.append(Paragraph(detail, styles['Normal']))
                    
                    story.append(Spacer(1, 0.3*inch))
            else:
                story.append(Paragraph("No vulnerabilities detected!", styles['Heading2']))
            
            # Build PDF
            doc.build(story)
            print(f"[✓] PDF report generated: {output_file}")
            return output_file
            
        except ImportError:
            print("[!] PDF generation requires reportlab library")
            print("    Install with: pip install reportlab")
            return None
        except Exception as e:
            print(f"[ERROR] PDF generation failed: {str(e)}")
            return None


def main():
    """Example usage of the Report Generator."""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python report_generator.py <results.json> [format]")
        print("Formats: html, json, pdf, all (default: html)")
        print("Example: python report_generator.py reports/scan_results.json html")
        sys.exit(1)
    
    results_file = sys.argv[1]
    output_format = sys.argv[2].lower() if len(sys.argv) > 2 else 'html'
    
    # Load scan results
    try:
        with open(results_file, 'r') as f:
            scan_results = json.load(f)
    except Exception as e:
        print(f"[ERROR] Failed to load results: {e}")
        sys.exit(1)
    
    # Extract target URL
    target_url = scan_results.get('target', 'Unknown')
    
    # Generate report
    generator = ReportGenerator(scan_results, target_url)
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    
    if output_format == 'html' or output_format == 'all':
        generator.generate_html_report(f'reports/security_report_{timestamp}.html')
    
    if output_format == 'json' or output_format == 'all':
        generator.generate_json_report(f'reports/security_report_{timestamp}.json')
    
    if output_format == 'pdf' or output_format == 'all':
        generator.generate_pdf_report(f'reports/security_report_{timestamp}.pdf')


if __name__ == "__main__":
    main()
