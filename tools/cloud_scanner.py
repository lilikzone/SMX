#!/usr/bin/env python3
"""
Cloud Security Scanner for SMX Enterprise
AWS, Azure, GCP security assessment and attack chain identification
"""

import subprocess
import json
import sys
import os
import re
from pathlib import Path

class CloudSecurityScanner:
    def __init__(self, cloud_provider=None, target=None):
        self.cloud_provider = cloud_provider
        self.target = target
        self.results = {
            "cloud_provider": cloud_provider,
            "target": target,
            "findings": [],
            "attack_chains": [],
            "risk_score": 0,
            "recommendations": []
        }
    
    def detect_cloud_provider(self):
        """Auto-detect cloud provider from target or environment"""
        if self.cloud_provider:
            return self.cloud_provider
        
        # Try to detect from target domain
        if self.target:
            if '.amazonaws.com' in self.target or 's3.amazonaws.com' in self.target:
                return 'aws'
            elif '.blob.core.windows.net' in self.target or '.azurewebsites.net' in self.target:
                return 'azure'
            elif 'storage.googleapis.com' in self.target or '.appspot.com' in self.target:
                return 'gcp'
        
        # Try to detect from environment
        if os.environ.get('AWS_ACCESS_KEY_ID'):
            return 'aws'
        elif os.environ.get('AZURE_CLIENT_ID'):
            return 'azure'
        elif os.environ.get('GOOGLE_APPLICATION_CREDENTIALS'):
            return 'gcp'
        
        return None
    
    def check_aws_iam(self):
        """Check AWS IAM security"""
        findings = []
        
        try:
            # Check for IAM users
            cmd = "aws iam list-users --output json"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                users = json.loads(result.stdout)
                for user in users.get('Users', []):
                    # Check for access keys
                    keys_cmd = f"aws iam list-access-keys --user-name {user['UserName']} --output json"
                    keys_result = subprocess.run(keys_cmd, shell=True, capture_output=True, text=True)
                    
                    if keys_result.returncode == 0:
                        keys = json.loads(keys_result.stdout)
                        if len(keys.get('AccessKeyMetadata', [])) > 0:
                            findings.append({
                                "type": "AWS_IAM_ACCESS_KEY",
                                "severity": "Medium",
                                "description": f"IAM user {user['UserName']} has access keys",
                                "location": f"IAM user: {user['UserName']}",
                                "remediation": "Remove unused access keys, enable MFA"
                            })
            
            # Check for IAM policies
            cmd = "aws iam list-policies --scope Local --output json"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                policies = json.loads(result.stdout)
                for policy in policies.get('Policies', []):
                    # Get policy document
                    doc_cmd = f"aws iam get-policy-version --policy-arn {policy['Arn']} --version-id {policy['DefaultVersionId']} --output json"
                    doc_result = subprocess.run(doc_cmd, shell=True, capture_output=True, text=True)
                    
                    if doc_result.returncode == 0:
                        doc = json.loads(doc_result.stdout)
                        policy_doc = doc.get('PolicyVersion', {}).get('Document', {})
                        
                        # Check for overly permissive policies
                        if self._check_permissive_policy(policy_doc):
                            findings.append({
                                "type": "AWS_IAM_PERMISSIVE_POLICY",
                                "severity": "High",
                                "description": f"IAM policy {policy['PolicyName']} is overly permissive",
                                "location": f"IAM policy: {policy['Arn']}",
                                "remediation": "Apply principle of least privilege"
                            })
        
        except Exception as e:
            findings.append({
                "type": "ERROR",
                "severity": "Info",
                "description": f"Error checking AWS IAM: {str(e)}",
                "location": "AWS IAM",
                "remediation": "Check AWS credentials and permissions"
            })
        
        return findings
    
    def check_aws_s3(self):
        """Check AWS S3 security"""
        findings = []
        
        try:
            # List all S3 buckets
            cmd = "aws s3api list-buckets --output json"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                buckets = json.loads(result.stdout)
                for bucket in buckets.get('Buckets', []):
                    bucket_name = bucket['Name']
                    
                    # Check bucket policy
                    policy_cmd = f"aws s3api get-bucket-policy --bucket {bucket_name} --output json 2>/dev/null || echo '{{}}'"
                    policy_result = subprocess.run(policy_cmd, shell=True, capture_output=True, text=True)
                    
                    policy_data = {}
                    try:
                        if policy_result.stdout.strip():
                            policy_data = json.loads(policy_result.stdout)
                    except:
                        pass
                    
                    # Check ACL
                    acl_cmd = f"aws s3api get-bucket-acl --bucket {bucket_name} --output json"
                    acl_result = subprocess.run(acl_cmd, shell=True, capture_output=True, text=True)
                    
                    if acl_result.returncode == 0:
                        acl = json.loads(acl_result.stdout)
                        for grant in acl.get('Grants', []):
                            grantee = grant.get('Grantee', {})
                            if grantee.get('Type') == 'Group' and grantee.get('URI') == 'http://acs.amazonaws.com/groups/global/AllUsers':
                                findings.append({
                                    "type": "AWS_S3_PUBLIC_ACCESS",
                                    "severity": "High",
                                    "description": f"S3 bucket {bucket_name} is publicly accessible",
                                    "location": f"S3 bucket: {bucket_name}",
                                    "remediation": "Remove public ACLs, enable block public access"
                                })
                                break
                    
                    # Check for sensitive files
                    list_cmd = f"aws s3api list-objects-v2 --bucket {bucket_name} --max-items 50 --output json"
                    list_result = subprocess.run(list_cmd, shell=True, capture_output=True, text=True)
                    
                    if list_result.returncode == 0:
                        objects = json.loads(list_result.stdout)
                        for obj in objects.get('Contents', []):
                            key = obj['Key']
                            if any(sensitive in key.lower() for sensitive in ['.env', 'config', 'secret', 'password', 'key', 'credential']):
                                findings.append({
                                    "type": "AWS_S3_SENSITIVE_FILE",
                                    "severity": "Medium",
                                    "description": f"S3 bucket {bucket_name} contains potentially sensitive file: {key}",
                                    "location": f"S3 bucket: {bucket_name}, key: {key}",
                                    "remediation": "Review file permissions, encrypt sensitive data"
                                })
        
        except Exception as e:
            findings.append({
                "type": "ERROR",
                "severity": "Info",
                "description": f"Error checking AWS S3: {str(e)}",
                "location": "AWS S3",
                "remediation": "Check AWS credentials and permissions"
            })
        
        return findings
    
    def check_azure_storage(self):
        """Check Azure Storage security"""
        findings = []
        
        try:
            # List storage accounts
            cmd = "az storage account list --output json"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                accounts = json.loads(result.stdout)
                for account in accounts:
                    account_name = account['name']
                    
                    # Check if blob service allows public access
                    if account.get('allowBlobPublicAccess', True):
                        findings.append({
                            "type": "AZURE_STORAGE_PUBLIC_ACCESS",
                            "severity": "High",
                            "description": f"Azure storage account {account_name} allows public blob access",
                            "location": f"Storage account: {account_name}",
                            "remediation": "Disable allowBlobPublicAccess"
                        })
                    
                    # Get connection string and check containers
                    conn_cmd = f"az storage account show-connection-string --name {account_name} --output json"
                    conn_result = subprocess.run(conn_cmd, shell=True, capture_output=True, text=True)
                    
                    if conn_result.returncode == 0:
                        conn_info = json.loads(conn_result.stdout)
                        conn_string = conn_info.get('connectionString', '')
                        
                        if conn_string:
                            # List containers
                            container_cmd = f"az storage container list --connection-string '{conn_string}' --output json"
                            container_result = subprocess.run(container_cmd, shell=True, capture_output=True, text=True)
                            
                            if container_result.returncode == 0:
                                containers = json.loads(container_result.stdout)
                                for container in containers:
                                    container_name = container['name']
                                    
                                    # Check container access policy
                                    policy_cmd = f"az storage container show --name {container_name} --connection-string '{conn_string}' --output json"
                                    policy_result = subprocess.run(policy_cmd, shell=True, capture_output=True, text=True)
                                    
                                    if policy_result.returncode == 0:
                                        container_info = json.loads(policy_result.stdout)
                                        if container_info.get('publicAccess') != 'None':
                                            findings.append({
                                                "type": "AZURE_CONTAINER_PUBLIC_ACCESS",
                                                "severity": "High",
                                                "description": f"Azure container {container_name} in account {account_name} has public access",
                                                "location": f"Container: {container_name}, Account: {account_name}",
                                                "remediation": "Set publicAccess to 'None'"
                                            })
        
        except Exception as e:
            findings.append({
                "type": "ERROR",
                "severity": "Info",
                "description": f"Error checking Azure Storage: {str(e)}",
                "location": "Azure Storage",
                "remediation": "Check Azure CLI installation and authentication"
            })
        
        return findings
    
    def check_gcp_storage(self):
        """Check GCP Cloud Storage security"""
        findings = []
        
        try:
            # List storage buckets
            cmd = "gsutil ls"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                buckets = result.stdout.strip().split('\n')
                for bucket_url in buckets:
                    if bucket_url:
                        bucket_name = bucket_url.replace('gs://', '').rstrip('/')
                        
                        # Check bucket IAM policy
                        iam_cmd = f"gsutil iam get gs://{bucket_name}"
                        iam_result = subprocess.run(iam_cmd, shell=True, capture_output=True, text=True)
                        
                        if iam_result.returncode == 0:
                            try:
                                iam_policy = json.loads(iam_result.stdout)
                                for binding in iam_policy.get('bindings', []):
                                    if 'allUsers' in binding.get('members', []) or 'allAuthenticatedUsers' in binding.get('members', []):
                                        findings.append({
                                            "type": "GCP_STORAGE_PUBLIC_ACCESS",
                                            "severity": "High",
                                            "description": f"GCP bucket {bucket_name} is publicly accessible",
                                            "location": f"GCP bucket: {bucket_name}",
                                            "remediation": "Remove allUsers/allAuthenticatedUsers from IAM policy"
                                        })
                                        break
                            except:
                                pass
                        
                        # Check for sensitive files
                        list_cmd = f"gsutil ls -l gs://{bucket_name}/** 2>/dev/null | head -20"
                        list_result = subprocess.run(list_cmd, shell=True, capture_output=True, text=True)
                        
                        if list_result.returncode == 0:
                            lines = list_result.stdout.strip().split('\n')
                            for line in lines:
                                if line and not line.startswith('TOTAL'):
                                    parts = line.split()
                                    if len(parts) >= 3:
                                        file_path = parts[-1]
                                        if any(sensitive in file_path.lower() for sensitive in ['.env', 'config', 'secret', 'password', 'key', 'credential', '.json']):
                                            findings.append({
                                                "type": "GCP_STORAGE_SENSITIVE_FILE",
                                                "severity": "Medium",
                                                "description": f"GCP bucket {bucket_name} contains potentially sensitive file",
                                                "location": f"GCP bucket: {bucket_name}, file: {file_path}",
                                                "remediation": "Review file permissions, encrypt sensitive data"
                                            })
        
        except Exception as e:
            findings.append({
                "type": "ERROR",
                "severity": "Info",
                "description": f"Error checking GCP Storage: {str(e)}",
                "location": "GCP Storage",
                "remediation": "Check gcloud authentication and gsutil installation"
            })
        
        return findings
    
    def _check_permissive_policy(self, policy_doc):
        """Check if IAM policy is overly permissive"""
        if not isinstance(policy_doc, dict):
            return False
        
        statements = policy_doc.get('Statement', [])
        if not isinstance(statements, list):
            statements = [statements]
        
        for statement in statements:
            # Check for wildcard actions
            action = statement.get('Action', [])
            if isinstance(action, str):
                action = [action]
            
            if '*' in action or 'iam:*' in action or 's3:*' in action or 'ec2:*' in action:
                return True
            
            # Check for wildcard resources
            resource = statement.get('Resource', [])
            if isinstance(resource, str):
                resource = [resource]
            
            if '*' in resource:
                return True
        
        return False
    
    def identify_attack_chains(self, findings):
        """Identify potential attack chains from findings"""
        chains = []
        
        # Cloud storage public access -> data exfiltration
        storage_findings = [f for f in findings if 'PUBLIC_ACCESS' in f['type']]
        if storage_findings:
            chains.append({
                "name": "Cloud Storage Data Exfiltration",
                "description": "Publicly accessible cloud storage can lead to data breach",
                "steps": [
                    "1. Identify publicly accessible storage (S3/GCS/Azure Blob)",
                    "2. Enumerate files and directories",
                    "3. Download sensitive data",
                    "4. Use credentials/configs for further access"
                ],
                "severity": "High"
            })
        
        # IAM overly permissive -> privilege escalation
        iam_findings = [f for f in findings if 'IAM' in f['type'] and 'PERMISSIVE' in f['type']]
        if iam_findings:
            chains.append({
                "name": "IAM Privilege Escalation",
                "description": "Overly permissive IAM policies can lead to privilege escalation",
                "steps": [
                    "1. Identify permissive IAM policies",
                    "2. Abuse wildcard permissions",
                    "3. Create new users/roles with admin access",
                    "4. Access sensitive resources"
                ],
                "severity": "Critical"
            })
        
        # Sensitive files in storage -> credential theft
        sensitive_findings = [f for f in findings if 'SENSITIVE_FILE' in f['type']]
        if sensitive_findings:
            chains.append({
                "name": "Credential Theft from Storage",
                "description": "Sensitive files in cloud storage can contain credentials",
                "steps": [
                    "1. Find .env/config/credential files in storage",
                    "2. Extract API keys, passwords, tokens",
                    "3. Use credentials to access other services",
                    "4. Move laterally within cloud environment"
                ],
                "severity": "High"
            })
        
        return chains
    
    def calculate_risk_score(self, findings, chains):
        """Calculate overall risk score"""
        score = 0
        
        # Add points for findings
        severity_points = {
            "Critical": 20,
            "High": 10,
            "Medium": 5,
            "Low": 2,
            "Info": 0
        }
        
        for finding in findings:
            score += severity_points.get(finding.get('severity', 'Info'), 0)
        
        # Add points for attack chains
        for chain in chains:
            if chain.get('severity') == 'Critical':
                score += 30
            elif chain.get('severity') == 'High':
                score += 15
            elif chain.get('severity') == 'Medium':
                score += 8
        
        return min(score, 100)
    
    def generate_recommendations(self, findings, chains):
        """Generate actionable recommendations"""
        recommendations = []
        
        # General cloud security recommendations
        recommendations.append({
            "priority": "High",
            "action": "Enable CloudTrail/Azure Monitor/Cloud Audit Logs",
            "reason": "Comprehensive logging is essential for security monitoring"
        })
        
        recommendations.append({
            "priority": "High",
            "action": "Implement least privilege IAM policies",
            "reason": "Reduce attack surface by minimizing permissions"
        })
        
        # Specific recommendations based on findings
        if any('PUBLIC_ACCESS' in f['type'] for f in findings):
            recommendations.append({
                "priority": "Critical",
                "action": "Review and fix public storage access",
                "reason": "Public storage can lead to data breaches"
            })
        
        if any('PERMISSIVE' in f['type'] for f in findings):
            recommendations.append({
                "priority": "Critical",
                "action": "Audit and restrict IAM policies",
                "reason": "Overly permissive policies enable privilege escalation"
            })
        
        if any('SENSITIVE_FILE' in f['type'] for f in findings):
            recommendations.append({
                "priority": "High",
                "action": "Scan and remove sensitive files from storage",
                "reason": "Sensitive files in storage are common attack vectors"
            })
        
        return recommendations
    
    def run_cloud_scan(self):
        """Run complete cloud security scan"""
        print(f"[*] Starting cloud security scan for {self.cloud_provider}")
        
        # Auto-detect provider if not specified
        if not self.cloud_provider:
            self.cloud_provider = self.detect_cloud_provider()
            if not self.cloud_provider:
                print("[!] Could not detect cloud provider. Please specify with --provider")
                return None
        
        print(f"[*] Detected cloud provider: {self.cloud_provider}")
        
        findings = []
        
        # Run provider-specific checks
        if self.cloud_provider.lower() == 'aws':
            print("[+] Checking AWS IAM security...")
            findings.extend(self.check_aws_iam())
            
            print("[+] Checking AWS S3 security...")
            findings.extend(self.check_aws_s3())
            
            # Add more AWS checks as needed
        
        elif self.cloud_provider.lower() == 'azure':
            print("[+] Checking Azure Storage security...")
            findings.extend(self.check_azure_storage())
            
            # Add more Azure checks as needed
        
        elif self.cloud_provider.lower() == 'gcp':
            print("[+] Checking GCP Storage security...")
            findings.extend(self.check_gcp_storage())
            
            # Add more GCP checks as needed
        
        else:
            print(f"[!] Unsupported cloud provider: {self.cloud_provider}")
            return None
        
        # Identify attack chains
        print("[+] Identifying potential attack chains...")
        chains = self.identify_attack_chains(findings)
        
        # Calculate risk score
        risk_score = self.calculate_risk_score(findings, chains)
        
        # Generate recommendations
        recommendations = self.generate_recommendations(findings, chains)
        
        # Compile results
        self.results['findings'] = findings
        self.results['attack_chains'] = chains
        self.results['risk_score'] = risk_score
        self.results['recommendations'] = recommendations
        
        print(f"[*] Scan completed. Risk score: {risk_score}/100")
        print(f"[*] Found {len(findings)} issues and {len(chains)} attack chains")
        
        return self.results
    
    def generate_report(self, output_file=None):
        """Generate formatted report"""
        report = f"""
Cloud Security Assessment Report
================================
Provider: {self.results['cloud_provider']}
Target: {self.results['target'] or 'Environment scan'}
Risk Score: {self.results['risk_score']}/100

SUMMARY
-------
Findings: {len(self.results['findings'])}
Attack Chains: {len(self.results['attack_chains'])}
Critical Issues: {len([f for f in self.results['findings'] if f['severity'] == 'Critical'])}
High Issues: {len([f for f in self.results['findings'] if f['severity'] == 'High'])}
"""
        
        # Findings
        if self.results['findings']:
            report += f"""
DETAILED FINDINGS
-----------------
"""
            for finding in self.results['findings']:
                report += f"""
[{finding['severity']}] {finding['type']}
Location: {finding['location']}
Description: {finding['description']}
Remediation: {finding['remediation']}
"""
        
        # Attack Chains
        if self.results['attack_chains']:
            report += f"""
ATTACK CHAINS
-------------
"""
            for chain in self.results['attack_chains']:
                report += f"""
{chain['name']} ({chain['severity']})
{chain['description']}
Steps:
"""
                for step in chain['steps']:
                    report += f"  {step}\n"
        
        # Recommendations
        if self.results['recommendations']:
            report += f"""
RECOMMENDATIONS
---------------
"""
            for rec in self.results['recommendations']:
                report += f"""
[{rec['priority']}] {rec['action']}
Reason: {rec['reason']}
"""
        
        # Next Steps
        report += f"""
NEXT STEPS
----------
1. Review critical and high severity findings immediately
2. Implement recommendations in priority order
3. Schedule regular cloud security assessments
4. Enable continuous monitoring and alerting
"""
        
        if output_file:
            with open(output_file, 'w') as f:
                f.write(report)
            print(f"[*] Report saved to: {output_file}")
            
            # Also save JSON
            json_file = output_file.replace('.txt', '.json').replace('.md', '.json')
            with open(json_file, 'w') as f:
                json.dump(self.results, f, indent=2)
            print(f"[*] JSON results saved to: {json_file}")
        
        return report

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Cloud Security Scanner for SMX')
    parser.add_argument('--provider', '-p', choices=['aws', 'azure', 'gcp'], 
                       help='Cloud provider (aws, azure, gcp)')
    parser.add_argument('--target', '-t', help='Target domain or resource')
    parser.add_argument('--output', '-o', help='Output file for report')
    parser.add_argument('--auto-detect', '-a', action='store_true', 
                       help='Auto-detect cloud provider from environment')
    
    args = parser.parse_args()
    
    if not args.provider and not args.auto_detect:
        print("Error: Please specify cloud provider or use --auto-detect")
        parser.print_help()
        sys.exit(1)
    
    scanner = CloudSecurityScanner(args.provider, args.target)
    results = scanner.run_cloud_scan()
    
    if results:
        report = scanner.generate_report(args.output)
        print(report)
    else:
        print("Scan failed or no cloud provider detected.")

if __name__ == "__main__":
    main()