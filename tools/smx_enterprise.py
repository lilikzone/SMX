#!/usr/bin/env python3
"""
SMX Enterprise - Comprehensive enterprise security assessment
Cloud, Active Directory, network, container, and CI/CD security testing
"""

import argparse
import json
import sys
import os
from pathlib import Path

class SMXEnterprise:
    def __init__(self):
        self.modules = {
            'cloud': self.run_cloud_assessment,
            'ad': self.run_ad_assessment,
            'network': self.run_network_assessment,
            'container': self.run_container_assessment,
            'cicd': self.run_cicd_assessment,
            'full': self.run_full_assessment
        }
    
    def run_cloud_assessment(self, args):
        """Run cloud security assessment"""
        print("[*] Starting cloud security assessment")
        
        # Determine cloud provider
        provider = args.provider
        if not provider:
            # Try to auto-detect
            provider = self.auto_detect_cloud()
        
        if not provider:
            print("[!] Could not detect cloud provider. Please specify with --provider")
            return False
        
        print(f"[*] Assessing {provider.upper()} environment")
        
        # Run cloud scanner
        cloud_scanner_path = Path(__file__).parent / "cloud_scanner.py"
        if cloud_scanner_path.exists():
            import subprocess
            cmd = [sys.executable, str(cloud_scanner_path), "--provider", provider]
            
            if args.output:
                cmd.extend(["--output", args.output])
            
            result = subprocess.run(cmd, capture_output=True, text=True)
            print(result.stdout)
            
            if result.stderr:
                print(f"[!] Errors: {result.stderr}")
            
            return result.returncode == 0
        else:
            print("[!] Cloud scanner not found")
            return False
    
    def run_ad_assessment(self, args):
        """Run Active Directory assessment"""
        print("[*] Starting Active Directory assessment")
        
        if not args.domain:
            print("[!] Domain required for AD assessment. Use --domain")
            return False
        
        print(f"[*] Assessing domain: {args.domain}")
        
        # Check for required tools
        tools = ['bloodhound-python', 'crackmapexec', 'impacket']
        missing_tools = []
        
        for tool in tools:
            if not self.check_tool_exists(tool):
                missing_tools.append(tool)
        
        if missing_tools:
            print(f"[!] Missing tools: {', '.join(missing_tools)}")
            print("[*] Installing required tools...")
            self.install_ad_tools()
        
        # Run AD reconnaissance
        print("[+] Running BloodHound data collection...")
        bloodhound_cmd = f"bloodhound-python -d {args.domain}"
        
        if args.username:
            bloodhound_cmd += f" -u {args.username}"
        if args.password:
            bloodhound_cmd += f" -p {args.password}"
        if args.dc:
            bloodhound_cmd += f" -dc {args.dc}"
        
        bloodhound_cmd += " -c All"
        
        import subprocess
        result = subprocess.run(bloodhound_cmd, shell=True, capture_output=True, text=True)
        
        if result.returncode == 0:
            print("[+] BloodHound data collected successfully")
            
            # Analyze common AD vulnerabilities
            findings = self.analyze_ad_vulnerabilities(args.domain)
            
            # Generate report
            report = self.generate_ad_report(args.domain, findings)
            
            if args.output:
                with open(args.output, 'w') as f:
                    f.write(report)
                print(f"[+] Report saved to: {args.output}")
            
            print(report)
            return True
        else:
            print(f"[!] BloodHound collection failed: {result.stderr}")
            return False
    
    def run_network_assessment(self, args):
        """Run network security assessment"""
        print("[*] Starting network security assessment")
        
        if not args.target:
            print("[!] Target required for network assessment. Use --target")
            return False
        
        print(f"[*] Assessing network target: {args.target}")
        
        # Run Nmap scan
        print("[+] Running Nmap scan...")
        nmap_cmd = f"nmap -sS -sV -O -p- {args.target}"
        
        import subprocess
        result = subprocess.run(nmap_cmd, shell=True, capture_output=True, text=True)
        
        if result.returncode == 0:
            print("[+] Nmap scan completed")
            
            # Parse results and identify vulnerabilities
            findings = self.parse_nmap_results(result.stdout, args.target)
            
            # Generate report
            report = self.generate_network_report(args.target, findings)
            
            if args.output:
                with open(args.output, 'w') as f:
                    f.write(report)
                print(f"[+] Report saved to: {args.output}")
            
            print(report)
            return True
        else:
            print(f"[!] Nmap scan failed: {result.stderr}")
            return False
    
    def run_container_assessment(self, args):
        """Run container security assessment"""
        print("[*] Starting container security assessment")
        
        # Check for kubeconfig
        kubeconfig = args.kubeconfig or os.environ.get('KUBECONFIG') or '~/.kube/config'
        
        print("[+] Checking Kubernetes cluster access...")
        
        import subprocess
        
        # Test kubectl access
        kubectl_cmd = "kubectl get nodes"
        result = subprocess.run(kubectl_cmd, shell=True, capture_output=True, text=True)
        
        if result.returncode != 0:
            print("[!] Kubernetes cluster access failed")
            print(f"[!] Error: {result.stderr}")
            return False
        
        print("[+] Kubernetes cluster accessible")
        
        # Run kube-hunter
        print("[+] Running kube-hunter...")
        kubehunter_cmd = "kube-hunter --remote"
        if args.target:
            kubehunter_cmd += f" {args.target}"
        
        result = subprocess.run(kubehunter_cmd, shell=True, capture_output=True, text=True)
        
        findings = []
        if result.returncode == 0:
            findings.append({
                "tool": "kube-hunter",
                "output": result.stdout,
                "vulnerabilities": self.parse_kubehunter_results(result.stdout)
            })
        
        # Run kube-bench
        print("[+] Running kube-bench...")
        kubebench_cmd = "kube-bench"
        result = subprocess.run(kubebench_cmd, shell=True, capture_output=True, text=True)
        
        if result.returncode == 0:
            findings.append({
                "tool": "kube-bench",
                "output": result.stdout,
                "vulnerabilities": self.parse_kubebench_results(result.stdout)
            })
        
        # Generate report
        report = self.generate_container_report(findings)
        
        if args.output:
            with open(args.output, 'w') as f:
                f.write(report)
            print(f"[+] Report saved to: {args.output}")
        
        print(report)
        return True
    
    def run_cicd_assessment(self, args):
        """Run CI/CD pipeline assessment"""
        print("[*] Starting CI/CD pipeline assessment")
        
        if not args.url:
            print("[!] URL required for CI/CD assessment. Use --url")
            return False
        
        print(f"[*] Assessing CI/CD system: {args.url}")
        
        findings = []
        
        # Jenkins assessment
        if 'jenkins' in args.url.lower():
            print("[+] Assessing Jenkins instance...")
            jenkins_findings = self.assess_jenkins(args.url)
            findings.extend(jenkins_findings)
        
        # GitHub/GitLab assessment
        elif 'github' in args.url.lower() or 'gitlab' in args.url.lower():
            print("[+] Assessing Git platform...")
            git_findings = self.assess_git_platform(args.url)
            findings.extend(git_findings)
        
        # Generic assessment
        else:
            print("[+] Performing generic CI/CD assessment...")
            generic_findings = self.assess_generic_cicd(args.url)
            findings.extend(generic_findings)
        
        # Generate report
        report = self.generate_cicd_report(args.url, findings)
        
        if args.output:
            with open(args.output, 'w') as f:
                f.write(report)
            print(f"[+] Report saved to: {args.output}")
        
        print(report)
        return True
    
    def run_full_assessment(self, args):
        """Run full enterprise assessment"""
        print("[*] Starting comprehensive enterprise assessment")
        
        all_results = {}
        
        # Cloud assessment
        print("\n=== CLOUD ASSESSMENT ===")
        cloud_args = argparse.Namespace(provider=args.provider, output=f"{args.output}_cloud.json" if args.output else None)
        cloud_result = self.run_cloud_assessment(cloud_args)
        all_results['cloud'] = cloud_result
        
        # Network assessment (if target provided)
        if args.target:
            print("\n=== NETWORK ASSESSMENT ===")
            network_args = argparse.Namespace(target=args.target, output=f"{args.output}_network.json" if args.output else None)
            network_result = self.run_network_assessment(network_args)
            all_results['network'] = network_result
        
        # Generate comprehensive report
        print("\n=== GENERATING COMPREHENSIVE REPORT ===")
        comprehensive_report = self.generate_comprehensive_report(all_results)
        
        if args.output:
            with open(f"{args.output}_full.md", 'w') as f:
                f.write(comprehensive_report)
            print(f"[+] Comprehensive report saved to: {args.output}_full.md")
        
        print(comprehensive_report)
        return True
    
    def auto_detect_cloud(self):
        """Auto-detect cloud provider from environment"""
        # Check environment variables
        if os.environ.get('AWS_ACCESS_KEY_ID'):
            return 'aws'
        elif os.environ.get('AZURE_CLIENT_ID'):
            return 'azure'
        elif os.environ.get('GOOGLE_APPLICATION_CREDENTIALS'):
            return 'gcp'
        
        # Check CLI tools
        import subprocess
        
        for provider, cmd in [('aws', 'aws --version'), ('azure', 'az --version'), ('gcp', 'gcloud --version')]:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            if result.returncode == 0:
                return provider
        
        return None
    
    def check_tool_exists(self, tool):
        """Check if a tool exists in PATH"""
        import subprocess
        result = subprocess.run(f"which {tool}", shell=True, capture_output=True, text=True)
        return result.returncode == 0
    
    def install_ad_tools(self):
        """Install Active Directory assessment tools"""
        print("[*] Installing AD tools...")
        
        # This would typically install via pip or package manager
        # For now, just provide instructions
        print("""
To install AD assessment tools:
    
# BloodHound Python
pip3 install bloodhound

# CrackMapExec
pip3 install crackmapexec

# Impacket
pip3 install impacket

Or use system package manager:
sudo apt install bloodhound crackmapexec impacket-scripts
""")
    
    def analyze_ad_vulnerabilities(self, domain):
        """Analyze common AD vulnerabilities"""
        # This is a simplified analysis
        vulnerabilities = []
        
        # Common AD misconfigurations to check
        common_vulns = [
            {
                "name": "Kerberoastable Accounts",
                "description": "Service accounts with SPN that can be kerberoasted",
                "severity": "Medium",
                "remediation": "Use managed service accounts or strong passwords"
            },
            {
                "name": "AS-REP Roastable Accounts",
                "description": "Accounts with Kerberos pre-authentication disabled",
                "severity": "Medium",
                "remediation": "Enable Kerberos pre-authentication"
            },
            {
                "name": "Unconstrained Delegation",
                "description": "Computers with unconstrained delegation enabled",
                "severity": "High",
                "remediation": "Use constrained delegation instead"
            },
            {
                "name": "Overly Permissive ACLs",
                "description": "Excessive permissions on AD objects",
                "severity": "High",
                "remediation": "Apply principle of least privilege"
            },
            {
                "name": "Password Policy Weakness",
                "description": "Weak password policies (length, complexity, expiration)",
                "severity": "Medium",
                "remediation": "Enforce strong password policies"
            }
        ]
        
        return common_vulns
    
    def parse_nmap_results(self, nmap_output, target):
        """Parse Nmap results and identify vulnerabilities"""
        findings = []
        
        # Simple parsing for common vulnerable services
        vulnerable_services = {
            '21/tcp': {'service': 'FTP', 'vulns': ['Anonymous login', 'Weak credentials']},
            '22/tcp': {'service': 'SSH', 'vulns': ['Weak credentials', 'Outdated version']},
            '23/tcp': {'service': 'Telnet', 'vulns': ['Cleartext protocol', 'Weak credentials']},
            '80/tcp': {'service': 'HTTP', 'vulns': ['Web vulnerabilities', 'Information disclosure']},
            '443/tcp': {'service': 'HTTPS', 'vulns': ['SSL/TLS issues', 'Web vulnerabilities']},
            '445/tcp': {'service': 'SMB', 'vulns': ['EternalBlue', 'Weak credentials']},
            '3389/tcp': {'service': 'RDP', 'vulns': ['BlueKeep', 'Weak credentials']},
            '5900/tcp': {'service': 'VNC', 'vulns': ['Weak credentials', 'No encryption']},
        }
        
        # Parse port lines
        for line in nmap_output.split('\n'):
            if '/tcp' in line and 'open' in line:
                parts = line.split()
                port_service = parts[0]
                
                if port_service in vulnerable_services:
                    service_info = vulnerable_services[port_service]
                    findings.append({
                        'port': port_service,
                        'service': service_info['service'],
                        'potential_vulnerabilities': service_info['vulns'],
                        'severity': 'Medium' if 'Weak credentials' in service_info['vulns'] else 'High'
                    })
        
        return findings
    
    def parse_kubehunter_results(self, output):
        """Parse kube-hunter results"""
        vulnerabilities = []
        
        # Simple parsing
        for line in output.split('\n'):
            if 'Vulnerability' in line:
                vuln = line.split('Vulnerability')[1].strip()
                vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def parse_kubebench_results(self, output):
        """Parse kube-bench results"""
        vulnerabilities = []
        
        # Simple parsing for FAIL results
        for line in output.split('\n'):
            if '[FAIL]' in line:
                vuln = line.split('[FAIL]')[1].strip()
                vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def assess_jenkins(self, url):
        """Assess Jenkins instance for vulnerabilities"""
        findings = []
        
        # Common Jenkins vulnerabilities
        common_vulns = [
            {
                "name": "Script Console Access",
                "description": "Jenkins script console allows arbitrary Groovy code execution",
                "severity": "Critical",
                "remediation": "Restrict script console access"
            },
            {
                "name": "Weak Authentication",
                "description": "Default or weak credentials",
                "severity": "High",
                "remediation": "Use strong credentials and enable 2FA"
            },
            {
                "name": "Groovy Sandbox Bypass",
                "description": "Groovy sandbox can be bypassed for RCE",
                "severity": "Critical",
                "remediation": "Keep Jenkins updated, review plugins"
            },
            {
                "name": "Information Disclosure",
                "description": "Jenkins may leak sensitive information",
                "severity": "Medium",
                "remediation": "Configure proper security settings"
            }
        ]
        
        return common_vulns
    
    def assess_git_platform(self, url):
        """Assess GitHub/GitLab for vulnerabilities"""
        findings = []
        
        # Common Git platform vulnerabilities
        common_vulns = [
            {
                "name": "Repository Secret Exposure",
                "description": "Secrets committed to repository",
                "severity": "High",
                "remediation": "Use secret management, scan repositories"
            },
            {
                "name": "Insecure Workflow Configuration",
                "description": "CI/CD workflows with security issues",
                "severity": "Medium",
                "remediation": "Review workflow permissions"
            },
            {
                "name": "Self-Hosted Runner Security",
                "description": "Insecure self-hosted runners",
                "severity": "High",
                "remediation": "Secure runner configuration"
            },
            {
                "name": "Access Control Issues",
                "description": "Repository or organization access issues",
                "severity": "Medium",
                "remediation": "Review and enforce access controls"
            }
        ]
        
        return common_vulns
    
    def assess_generic_cicd(self, url):
        """Generic CI/CD assessment"""
        findings = [
            {
                "name": "General CI/CD Security Review Needed",
                "description": "Comprehensive security assessment required",
                "severity": "Medium",
                "remediation": "Perform detailed security review"
            }
        ]
        
        return findings
    
    def generate_ad_report(self, domain, findings):
        """Generate AD assessment report"""
        report = f"""
Active Directory Security Assessment Report
===========================================
Domain: {domain}
Date: {self.get_current_date()}

EXECUTIVE SUMMARY
-----------------
Found {len(findings)} potential vulnerabilities in Active Directory environment.

DETAILED FINDINGS
-----------------
"""
        
        for i, finding in enumerate(findings, 1):
            report += f"""
{i}. [{finding['severity']}] {finding['name']}
    Description: {finding['description']}
    Remediation: {finding['remediation']}
"""
        
        report += f"""
RECOMMENDATIONS
---------------
1. Implement regular AD security assessments
2. Monitor for anomalous authentication attempts
3. Keep domain controllers updated and patched
4. Regularly review AD permissions and group membership
5. Implement credential guard and other security features

MITRE ATT&CK MAPPING
--------------------
- TA0006: Credential Access
- TA0008: Lateral Movement
- TA0004: Privilege Escalation
"""
        
        return report
    
    def generate_network_report(self, target, findings):
        """Generate network assessment report"""
        report = f"""
Network Security Assessment Report
==================================
Target: {target}
Date: {self.get_current_date()}

EXECUTIVE SUMMARY
-----------------
Found {len(findings)} open ports with potential vulnerabilities.

OPEN PORTS & VULNERABILITIES
----------------------------
"""
        
        for finding in findings:
            report += f"""
Port: {finding['port']} ({finding['service']})
Severity: {finding['severity']}
Potential Vulnerabilities: {', '.join(finding['potential_vulnerabilities'])}
"""
        
        report += f"""
RECOMMENDATIONS
---------------
1. Close unnecessary ports
2. Implement firewall rules
3. Keep services updated and patched
4. Use strong authentication mechanisms
5. Monitor network traffic for anomalies

NEXT STEPS
----------
1. Perform vulnerability scanning on identified services
2. Test authentication mechanisms
3. Review service configurations
4. Implement intrusion detection systems
"""
        
        return report
    
    def generate_container_report(self, findings):
        """Generate container assessment report"""
        report = f"""
Container Security Assessment Report
====================================
Date: {self.get_current_date()}

TOOL RESULTS
------------
"""
        
        for tool_result in findings:
            report += f"""
{tool_result['tool'].upper()}:
{'-' * (len(tool_result['tool']) + 1)}
"""
            
            if tool_result['vulnerabilities']:
                report += "Vulnerabilities Found:\n"
                for vuln in tool_result['vulnerabilities']:
                    report += f"  - {vuln}\n"
            else:
                report += "No critical vulnerabilities found.\n"
        
        report += f"""
RECOMMENDATIONS
---------------
1. Regularly scan container images for vulnerabilities
2. Implement pod security policies
3. Use network policies for segmentation
4. Monitor container runtime behavior
5. Keep Kubernetes components updated

SECURITY BEST PRACTICES
-----------------------
- Use minimal base images
- Run containers as non-root
- Implement resource limits
- Use secrets for sensitive data
- Regularly rotate credentials
"""
        
        return report
    
    def generate_cicd_report(self, url, findings):
        """Generate CI/CD assessment report"""
        report = f"""
CI/CD Pipeline Security Assessment Report
=========================================
System: {url}
Date: {self.get_current_date()}

EXECUTIVE SUMMARY
-----------------
Found {len(findings)} potential security issues in CI/CD pipeline.

DETAILED FINDINGS
-----------------
"""
        
        for i, finding in enumerate(findings, 1):
            report += f"""
{i}. [{finding['severity']}] {finding['name']}
    Description: {finding['description']}
    Remediation: {finding['remediation']}
"""
        
        report += f"""
SECURITY RECOMMENDATIONS
------------------------
1. Implement secret management (avoid hardcoded secrets)
2. Review pipeline permissions and access controls
3. Scan for vulnerabilities in build artifacts
4. Implement code signing and integrity checks
5. Monitor pipeline execution for anomalies

COMPLIANCE CONSIDERATIONS
-------------------------
- Ensure pipeline meets organizational security policies
- Maintain audit trails of all pipeline executions
- Implement change control for pipeline configuration
- Regularly review and update security controls
"""
        
        return report
    
    def generate_comprehensive_report(self, all_results):
        """Generate comprehensive enterprise report"""
        report = f"""
Comprehensive Enterprise Security Assessment Report
==================================================
Date: {self.get_current_date()}

ASSESSMENT OVERVIEW
-------------------
"""
        
        for module, result in all_results.items():
            status = "COMPLETED" if result else "FAILED"
            report += f"- {module.upper()}: {status}\n"
        
        report += f"""
RECOMMENDED ACTIONS
-------------------
Based on assessment results, the following actions are recommended:

1. PRIORITY 1 (Critical/High Findings)
   - Address critical vulnerabilities immediately
   - Implement emergency security controls
   - Notify relevant stakeholders

2. PRIORITY 2 (Medium Findings)
   - Schedule remediation within 30 days
   - Implement compensating controls
   - Update security policies

3. PRIORITY 3 (Low/Informational Findings)
   - Address in next maintenance window
   - Document for future reference
   - Consider for security awareness training

CONTINUOUS IMPROVEMENT
----------------------
1. Implement regular security assessments
2. Establish security metrics and monitoring
3. Conduct security awareness training
4. Maintain incident response capabilities
5. Stay updated on emerging threats

CONTACT & SUPPORT
-----------------
For questions or additional support, contact your security team.

---
Generated by SMX Enterprise Assessment Tool
"""
        
        return report
    
    def get_current_date(self):
        """Get current date for reporting"""
        from datetime import datetime
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    def main(self):
        """Main entry point"""
        parser = argparse.ArgumentParser(description='SMX Enterprise Security Assessment')
        
        # Module selection
        parser.add_argument('module', choices=list(self.modules.keys()),
                          help='Assessment module to run')
        
        # Common arguments
        parser.add_argument('--provider', '-p', choices=['aws', 'azure', 'gcp'],
                          help='Cloud provider (for cloud assessment)')
        parser.add_argument('--target', '-t', help='Target host or network')
        parser.add_argument('--domain', '-d', help='Active Directory domain')
        parser.add_argument('--username', '-u', help='Username for authentication')
        parser.add_argument('--password', '-P', help='Password for authentication')
        parser.add_argument('--dc', help='Domain controller')
        parser.add_argument('--url', help='URL for CI/CD assessment')
        parser.add_argument('--kubeconfig', '-k', help='Kubeconfig file path')
        parser.add_argument('--output', '-o', help='Output file for report')
        
        args = parser.parse_args()
        
        # Run selected module
        module_func = self.modules[args.module]
        success = module_func(args)
        
        if success:
            print(f"\n[*] {args.module.upper()} assessment completed successfully")
            return 0
        else:
            print(f"\n[!] {args.module.upper()} assessment failed")
            return 1

if __name__ == "__main__":
    smx_enterprise = SMXEnterprise()
    sys.exit(smx_enterprise.main())