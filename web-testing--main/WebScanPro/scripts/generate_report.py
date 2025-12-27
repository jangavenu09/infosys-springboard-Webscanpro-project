#!/usr/bin/env python3
"""
WebScanPro HTML Report Generator

Converts scanner JSON export into a professional HTML report using Jinja2.
Optionally generates PDF using WeasyPrint or wkhtmltopdf.

Usage:
    python scripts/generate_report.py input.json
    python scripts/generate_report.py input.json --output report.html
    python scripts/generate_report.py input.json --pdf
    python scripts/generate_report.py input.json --output report.html --pdf
"""

import json
import sys
import argparse
import logging
from pathlib import Path
from datetime import datetime
import shutil
from typing import Dict, List, Any, Optional

try:
    from jinja2 import Environment, FileSystemLoader, select_autoescape
except ImportError:
    print("ERROR: Jinja2 is required. Install it with: pip install jinja2")
    sys.exit(1)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class ReportGenerator:
    """Generate HTML reports from scanner JSON exports."""

    def __init__(self, template_dir: Path, output_dir: Path = None):
        """
        Initialize the report generator.

        Args:
            template_dir: Path to directory containing Jinja2 templates
            output_dir: Path to output directory (default: dist/)
        """
        self.template_dir = template_dir
        self.output_dir = output_dir or Path("dist")
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # Initialize Jinja2
        self.env = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(['html', 'xml']),
            trim_blocks=True,
            lstrip_blocks=True
        )

    def load_json(self, json_file: Path) -> Dict[str, Any]:
        """
        Load and validate JSON scanner export.

        Args:
            json_file: Path to JSON file

        Returns:
            Parsed JSON dictionary

        Raises:
            ValueError: If JSON is invalid or missing required fields
        """
        logger.info(f"Loading JSON from {json_file}")

        if not json_file.exists():
            raise FileNotFoundError(f"JSON file not found: {json_file}")

        try:
            with open(json_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON format: {e}")

        # Validate required fields
        required_fields = ['title', 'generated_at', 'scanner_version', 'host', 'path', 'totals', 'issues']
        missing_fields = [field for field in required_fields if field not in data]

        if missing_fields:
            logger.warning(f"Missing fields in JSON: {missing_fields}")
            # Provide defaults for missing fields
            if 'title' not in data:
                data['title'] = 'Security Scan Report'
            if 'generated_at' not in data:
                data['generated_at'] = datetime.now().isoformat()
            if 'scanner_version' not in data:
                data['scanner_version'] = 'Unknown Scanner'
            if 'host' not in data:
                data['host'] = 'Unknown Host'
            if 'path' not in data:
                data['path'] = '/'
            if 'totals' not in data:
                data['totals'] = self._calculate_totals(data.get('issues', []))
            if 'issues' not in data:
                data['issues'] = []

        logger.info(f"Loaded {len(data.get('issues', []))} issues")
        return data

    def _calculate_totals(self, issues: List[Dict[str, Any]]) -> Dict[str, int]:
        """
        Calculate issue totals by severity.

        Args:
            issues: List of issue dictionaries

        Returns:
            Dictionary with counts by severity
        """
        totals = {
            'total': len(issues),
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0
        }

        for issue in issues:
            severity = issue.get('severity', 'Info').lower()
            if severity in totals:
                totals[severity] += 1

        return totals

    def normalize_issues(self, issues: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize issues to ensure all required fields exist.

        Args:
            issues: List of raw issue dictionaries

        Returns:
            List of normalized issue dictionaries
        """
        normalized = []

        for i, issue in enumerate(issues, 1):
            normalized_issue = {
                'title': issue.get('title', f'Issue #{i}'),
                'severity': issue.get('severity', 'Info'),
                'confidence': issue.get('confidence', 'Unknown'),
                'host': issue.get('host', 'Unknown'),
                'path': issue.get('path', '/'),
                'parameter': issue.get('parameter'),
                'description': issue.get('description', 'No description provided'),
                'remediation': issue.get('remediation', 'Review security best practices'),
                'request': issue.get('request', 'No request data available'),
                'response': issue.get('response', 'No response data available'),
                'references': issue.get('references', []),
                'classifications': issue.get('classifications', [])
            }

            # Ensure lists are actual lists
            if not isinstance(normalized_issue['references'], list):
                normalized_issue['references'] = []
            if not isinstance(normalized_issue['classifications'], list):
                normalized_issue['classifications'] = []

            logger.debug(f"Normalized issue: {normalized_issue['title']}")
            normalized.append(normalized_issue)

        return normalized

    def generate_html(self, data: Dict[str, Any], output_file: Path) -> Path:
        """
        Generate HTML report from template and data.

        Args:
            data: Dictionary containing report data
            output_file: Path to output HTML file

        Returns:
            Path to generated HTML file

        Raises:
            Exception: If template rendering fails
        """
        logger.info(f"Generating HTML report: {output_file}")

        try:
            template = self.env.get_template('report.html')
        except Exception as e:
            raise FileNotFoundError(f"Template not found: {e}")

        # Normalize issues
        data['issues'] = self.normalize_issues(data.get('issues', []))

        # Calculate totals
        if 'totals' not in data or not data['totals']:
            data['totals'] = self._calculate_totals(data['issues'])

        # Add JSON data for download functionality
        data['json_data'] = json.dumps(data, indent=2)

        try:
            html_content = template.render(data)
        except Exception as e:
            logger.error(f"Template rendering failed: {e}")
            raise

        # Write HTML file
        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)

        logger.info(f"HTML report generated: {output_file}")
        return output_file

    def generate_pdf(self, html_file: Path, pdf_file: Path) -> Optional[Path]:
        """
        Generate PDF from HTML using available tools.

        Args:
            html_file: Path to HTML file
            pdf_file: Path to output PDF file

        Returns:
            Path to generated PDF file, or None if failed

        Raises:
            Exception: If no PDF tool is available
        """
        logger.info(f"Attempting to generate PDF: {pdf_file}")

        # Try WeasyPrint first
        try:
            from weasyprint import HTML
            logger.info("Using WeasyPrint for PDF generation")
            HTML(str(html_file)).write_pdf(str(pdf_file))
            logger.info(f"PDF report generated: {pdf_file}")
            return pdf_file
        except ImportError:
            logger.debug("WeasyPrint not available")
        except Exception as e:
            logger.warning(f"WeasyPrint failed: {e}")

        # Try wkhtmltopdf
        if shutil.which('wkhtmltopdf'):
            logger.info("Using wkhtmltopdf for PDF generation")
            import subprocess
            try:
                subprocess.run(
                    ['wkhtmltopdf', str(html_file), str(pdf_file)],
                    check=True,
                    capture_output=True
                )
                logger.info(f"PDF report generated: {pdf_file}")
                return pdf_file
            except subprocess.CalledProcessError as e:
                logger.warning(f"wkhtmltopdf failed: {e}")

        # No PDF tool available
        logger.warning(
            "No PDF generation tool available.\n"
            "To generate PDFs, install one of:\n"
            "  - WeasyPrint: pip install weasyprint\n"
            "  - wkhtmltopdf: https://wkhtmltopdf.org/\n"
            "For now, use Print to PDF from the HTML report in your browser."
        )
        return None

    def run(self, json_file: Path, output_file: Path, generate_pdf: bool = False) -> int:
        """
        Main generator workflow.

        Args:
            json_file: Path to input JSON file
            output_file: Path to output HTML file
            generate_pdf: Whether to also generate PDF

        Returns:
            Exit code (0 for success, non-zero for failure)
        """
        try:
            # Load JSON
            data = self.load_json(json_file)

            # Generate HTML
            html_file = self.output_dir / output_file
            self.generate_html(data, html_file)

            # Generate PDF if requested
            if generate_pdf:
                pdf_file = html_file.with_suffix('.pdf')
                self.generate_pdf(html_file, pdf_file)

            logger.info("Report generation completed successfully")
            return 0

        except Exception as e:
            logger.error(f"Report generation failed: {e}")
            return 1


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='WebScanPro HTML Report Generator',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scripts/generate_report.py sample/sample_scan.json
  python scripts/generate_report.py sample/sample_scan.json --output my_report.html
  python scripts/generate_report.py sample/sample_scan.json --pdf
  python scripts/generate_report.py sample/sample_scan.json --output report.html --pdf
        """
    )

    parser.add_argument(
        'input',
        type=Path,
        help='Input JSON scanner export file'
    )

    parser.add_argument(
        '-o', '--output',
        type=str,
        default='report.html',
        help='Output HTML filename (default: report.html)'
    )

    parser.add_argument(
        '-d', '--output-dir',
        type=Path,
        default=Path('dist'),
        help='Output directory (default: dist/)'
    )

    parser.add_argument(
        '--pdf',
        action='store_true',
        help='Also generate PDF (requires WeasyPrint or wkhtmltopdf)'
    )

    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose logging'
    )

    args = parser.parse_args()

    # Set log level
    if args.verbose:
        logger.setLevel(logging.DEBUG)

    # Get template directory (relative to this script)
    script_dir = Path(__file__).parent
    template_dir = script_dir.parent / 'templates'

    if not template_dir.exists():
        logger.error(f"Template directory not found: {template_dir}")
        return 1

    # Create generator
    generator = ReportGenerator(template_dir, args.output_dir)

    # Run generator
    exit_code = generator.run(args.input, args.output, args.pdf)

    if exit_code == 0:
        output_path = args.output_dir / args.output
        print(f"\n✓ Report generated successfully!")
        print(f"  HTML: {output_path}")
        if args.pdf:
            print(f"  PDF: {output_path.with_suffix('.pdf')}")

    return exit_code


if __name__ == '__main__':
    sys.exit(main())
