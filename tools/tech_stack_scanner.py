#!/usr/bin/env python3
"""
Tech Stack Scanner for SMX
Automated technology stack fingerprinting and CVE analysis
"""

import subprocess
import json
import sys
import os
from pathlib import Path
import urllib.parse

class TechStackScanner:
    def __init__(self, target_url):
        self.target_url = target_url
        self.results = {
            "target": target_url,
            "web_server": {},
            "programming_language": {},
            "javascript_frameworks": [],
            "css_frameworks": [],
            "database": {},
            "operating_system": {},
            "cdn": [],
            "security_headers": {},
            "cves": [],
            "risk_score": 0
        }
    
    def run_curl_scan(self):
        """Basic HTTP headers and technology scan"""
        try:
            # Get headers
            cmd = f"curl -k -I -s '{self.target_url}'"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            headers = {}
            for line in result.stdout.split('\n'):
                if ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip()] = value.strip()
            
            self.results['security_headers'] = headers
            
            # Detect web server
            if 'Server' in headers:
                self.results['web_server']['name'] = headers['Server']
            
            # Detect via X-Powered-By
            if 'X-Powered-By' in headers:
                self.results['programming_language']['framework'] = headers['X-Powered-By']
            
            return True
        except Exception as e:
            print(f"Error in curl scan: {e}")
            return False
    
    def scan_html_content(self):
        """Scan HTML for technology indicators"""
        try:
            cmd = f"curl -k -s '{self.target_url}'"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            html = result.stdout.lower()
            
            # Detect jQuery
            if 'jquery' in html:
                # Try to extract version
                import re
                jquery_patterns = [
                    r'jquery[.-](\d+\.\d+\.\d+)',
                    r'jquery/(\d+\.\d+\.\d+)',
                    r'jquery-(\d+\.\d+\.\d+)',
                    r'jquery[.-](\d+\.\d+)',
                    r'jquery/(\d+\.\d+)',
                    r'jquery-(\d+\.\d+)'
                ]
                for pattern in jquery_patterns:
                    matches = re.findall(pattern, html)
                    if matches:
                        # Get all versions found
                        versions = list(set(matches))  # Remove duplicates
                        for version in versions:
                            # Ensure it's a full version (add .0 if needed)
                            if version.count('.') == 1:
                                version = f"{version}.0"
                            self.results['javascript_frameworks'].append({
                                'name': 'jQuery',
                                'version': version,
                                'location': 'HTML source'
                            })
                        break
            
            # Detect Bootstrap
            if 'bootstrap' in html:
                self.results['css_frameworks'].append('Bootstrap')
            
            # Detect React/Vue/Angular
            if 'react' in html or 'react-dom' in html:
                self.results['javascript_frameworks'].append('React')
            if 'vue' in html:
                self.results['javascript_frameworks'].append('Vue.js')
            if 'angular' in html:
                self.results['javascript_frameworks'].append('Angular')
            
            # Detect PHP indicators
            if 'phpsessid' in html or 'php' in html:
                self.results['programming_language']['name'] = 'PHP'
            
            return True
        except Exception as e:
            print(f"Error in HTML scan: {e}")
            return False
    
    def check_common_files(self):
        """Check for common files that reveal tech stack"""
        common_files = {
            '.env': 'Environment config',
            'package.json': 'Node.js dependencies',
            'composer.json': 'PHP dependencies',
            'Gemfile': 'Ruby dependencies',
            'requirements.txt': 'Python dependencies',
            'pom.xml': 'Java Maven',
            'build.gradle': 'Java Gradle',
            'web.config': 'IIS config',
            '.htaccess': 'Apache config',
            'robots.txt': 'Robots file',
            'sitemap.xml': 'Sitemap'
        }
        
        found_files = []
        for file, description in common_files.items():
            try:
                url = f"{self.target_url.rstrip('/')}/{file}"
                cmd = f"curl -k -s -o /dev/null -w '%{{http_code}}' '{url}'"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                status_code = result.stdout.strip()
                if status_code.isdigit() and int(status_code) < 500:  # Accept any non-5xx
                    found_files.append({
                        'file': file,
                        'description': description,
                        'status': result.stdout.strip()
                    })
            except:
                continue
        
        self.results['common_files'] = found_files
        return True
    
    def ssl_tls_scan(self):
        """Check SSL/TLS configuration"""
        try:
            domain = urllib.parse.urlparse(self.target_url).netloc
            cmd = f"echo | openssl s_client -connect {domain}:443 -servername {domain} 2>/dev/null | openssl x509 -noout -text"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            ssl_info = {}
            if 'Certificate:' in result.stdout:
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'Signature Algorithm:' in line:
                        ssl_info['signature_algorithm'] = line.split(':')[1].strip()
                    elif 'Public Key Algorithm:' in line:
                        ssl_info['public_key_algorithm'] = line.split(':')[1].strip()
                    elif 'Not Before:' in line:
                        ssl_info['valid_from'] = line.split(':')[1].strip()
                    elif 'Not After:' in line:
                        ssl_info['valid_until'] = line.split(':')[1].strip()
            
            self.results['ssl_info'] = ssl_info
            return True
        except Exception as e:
            print(f"Error in SSL scan: {e}")
            return False
    
    def analyze_cves(self):
        """Analyze potential CVEs based on detected technologies"""
        cves = []
        
        # Check jQuery CVEs
        for js_framework in self.results['javascript_frameworks']:
            if isinstance(js_framework, dict) and js_framework.get('name') == 'jQuery':
                version = js_framework.get('version', '')
                if version:
                    # Parse version for comparison
                    try:
                        major, minor, patch = map(int, version.split('.'))
                        
                        # CVE-2012-6708: XSS in jQuery before 1.9.0
                        if (major == 1 and minor < 9) or major == 0:
                            cves.append({'cve': 'CVE-2012-6708', 'description': 'XSS in jQuery before 1.9.0', 'severity': 'Medium'})
                        
                        # CVE-2015-9251: XSS in jQuery before 3.0.0
                        if major < 3:
                            cves.append({'cve': 'CVE-2015-9251', 'description': 'XSS in jQuery before 3.0.0', 'severity': 'Medium'})
                        
                        # CVE-2020-11022/11023: XSS in jQuery before 3.5.0
                        if major < 3 or (major == 3 and minor < 5):
                            cves.append({'cve': 'CVE-2020-11022', 'description': 'XSS in HTML manipulation', 'severity': 'Medium'})
                            cves.append({'cve': 'CVE-2020-11023', 'description': 'XSS in HTML manipulation', 'severity': 'Medium'})
                    
                    except ValueError:
                        # If version parsing fails, assume vulnerable if it's old version pattern
                        if version.startswith('1.') or version.startswith('2.'):
                            cves.append({'cve': 'CVE-2015-9251', 'description': 'XSS in jQuery before 3.0.0', 'severity': 'Medium'})
        
        # Check PHP CVEs
        if self.results['programming_language'].get('name') == 'PHP':
            cves.extend([
                {'cve': 'CVE-2019-11043', 'description': 'PHP-FPM RCE', 'severity': 'High'},
                {'cve': 'CVE-2021-21703', 'description': 'PHP buffer overflow', 'severity': 'High'}
            ])
        
        # Check nginx CVEs
        if self.results['web_server'].get('name', '').startswith('nginx'):
            cves.extend([
                {'cve': 'CVE-2021-23017', 'description': 'nginx DNS resolver vulnerability', 'severity': 'Medium'},
                {'cve': 'CVE-2019-20372', 'description': 'nginx HTTP/2 memory exhaustion', 'severity': 'Medium'}
            ])
        
        self.results['cves'] = cves
        
        # Calculate risk score
        risk_score = 0
        for cve in cves:
            if cve['severity'] == 'High':
                risk_score += 10
            elif cve['severity'] == 'Medium':
                risk_score += 5
            elif cve['severity'] == 'Low':
                risk_score += 2
        
        self.results['risk_score'] = min(risk_score, 100)
        
        return True
    
    def run_full_scan(self):
        """Run complete tech stack scan"""
        print(f"[*] Starting tech stack scan for {self.target_url}")
        
        steps = [
            ("HTTP Headers Scan", self.run_curl_scan),
            ("HTML Content Analysis", self.scan_html_content),
            ("Common Files Check", self.check_common_files),
            ("SSL/TLS Scan", self.ssl_tls_scan),
            ("CVE Analysis", self.analyze_cves)
        ]
        
        for step_name, step_func in steps:
            print(f"  [+] Running: {step_name}")
            step_func()
        
        print(f"[*] Scan completed. Risk score: {self.results['risk_score']}/100")
        
        return self.results
    
    def generate_report(self, output_file=None):
        """Generate formatted report"""
        report = f"""
Tech Stack Scan Report
======================
Target: {self.results['target']}
Scan Date: {subprocess.getoutput('date')}
Risk Score: {self.results['risk_score']}/100

SUMMARY
-------
"""
        
        # Web Server
        if self.results['web_server']:
            report += f"Web Server: {self.results['web_server'].get('name', 'Not detected')}\n"
        
        # Programming Language
        if self.results['programming_language']:
            lang = self.results['programming_language']
            report += f"Backend: {lang.get('name', 'Unknown')}"
            if 'framework' in lang:
                report += f" ({lang['framework']})"
            report += "\n"
        
        # JavaScript Frameworks
        if self.results['javascript_frameworks']:
            report += f"JavaScript: {', '.join([str(f) for f in self.results['javascript_frameworks']])}\n"
        
        # CSS Frameworks
        if self.results['css_frameworks']:
            report += f"CSS: {', '.join(self.results['css_frameworks'])}\n"
        
        # Security Headers
        if self.results['security_headers']:
            report += f"\nSECURITY HEADERS\n---------------\n"
            for key, value in self.results['security_headers'].items():
                report += f"{key}: {value}\n"
        
        # CVEs
        if self.results['cves']:
            report += f"\nPOTENTIAL CVEs ({len(self.results['cves'])} found)\n----------------\n"
            for cve in self.results['cves']:
                report += f"{cve['cve']}: {cve['description']} ({cve['severity']})\n"
        
        # Common Files
        if 'common_files' in self.results and self.results['common_files']:
            report += f"\nCOMMON FILES\n------------\n"
            for file_info in self.results['common_files']:
                report += f"{file_info['file']}: HTTP {file_info['status']} ({file_info['description']})\n"
        
        # Recommendations
        report += f"""
RECOMMENDATIONS
---------------
"""
        
        if self.results['risk_score'] >= 70:
            report += "CRITICAL: Immediate action required. Multiple high-risk vulnerabilities detected.\n"
        elif self.results['risk_score'] >= 40:
            report += "HIGH: Significant risks detected. Prioritize remediation.\n"
        elif self.results['risk_score'] >= 20:
            report += "MEDIUM: Several issues found. Schedule remediation.\n"
        else:
            report += "LOW: Minor issues found. Consider addressing in next update cycle.\n"
        
        # Specific recommendations
        if any('jquery' in str(f).lower() for f in self.results['javascript_frameworks']):
            report += "- Update jQuery to latest version (3.7.1+)\n"
        
        if not self.results['security_headers'].get('Content-Security-Policy'):
            report += "- Implement Content-Security-Policy header\n"
        
        if not self.results['security_headers'].get('Strict-Transport-Security'):
            report += "- Implement HSTS header\n"
        
        if output_file:
            with open(output_file, 'w') as f:
                f.write(report)
            print(f"[*] Report saved to: {output_file}")
        
        return report

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 tech_stack_scanner.py <target_url> [output_file]")
        print("Example: python3 tech_stack_scanner.py https://example.com report.txt")
        sys.exit(1)
    
    target_url = sys.argv[1]
    output_file = sys.argv[2] if len(sys.argv) > 2 else None
    
    scanner = TechStackScanner(target_url)
    results = scanner.run_full_scan()
    
    report = scanner.generate_report(output_file)
    print(report)
    
    # Also save JSON results
    if output_file:
        json_file = output_file.replace('.txt', '.json').replace('.md', '.json')
        with open(json_file, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"[*] JSON results saved to: {json_file}")

if __name__ == "__main__":
    main()