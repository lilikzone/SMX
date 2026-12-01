# SMX - Tech Stack First Scanning

## Overview
This steering modifies SMX workflow to perform **technology stack scanning FIRST** before any other security testing. Tech stack identification enables targeted vulnerability testing based on actual technologies in use.

## Activation Rules
- Load this steering BEFORE any bug-hunting or pentesting begins
- Applies to ALL web/API targets
- Must run before reconnaissance or vulnerability scanning
- When the user provides a target URL, automatically run tech stack scan

## Workflow Priority
1. **Tech Stack Scan** (FIRST - this steering)
2. Reconnaissance & OSINT
3. Vulnerability Scanning
4. Manual Testing
5. Validation & Reporting

## Scanning Methodology

### Phase 1: Automated Tech Stack Detection
```
python3 tools/tech_stack_scanner.py <target_url>
```

**Scans for:**
- Web Server (nginx, Apache, IIS)
- Programming Language (PHP, Node.js, Python, Java, .NET)
- JavaScript Frameworks (jQuery, React, Vue, Angular)
- CSS Frameworks (Bootstrap, Tailwind)
- Database Indicators (MySQL, PostgreSQL, MongoDB)
- Security Headers (CSP, HSTS, X-Frame-Options)
- SSL/TLS Configuration
- Common Files (.env, package.json, etc.)

### Phase 2: CVE Analysis
- Cross-reference detected technologies with known CVEs
- Calculate risk score based on outdated components
- Prioritize testing based on identified vulnerabilities

### Phase 3: Targeted Testing Plan
- Generate specific test cases based on tech stack
- Focus on framework-specific vulnerabilities
- Avoid wasting time on irrelevant tests

## Integration with Kiro

### Kiro Configuration Update
Add to Kiro settings to make tech stack scanning the default first step:

```bash
# In Kiro configuration or .kiro/steering/
# Set priority: tech-stack-first > recon > vulnerability-testing
```

### Automated Workflow
When user provides target:
1. Auto-run tech stack scanner
2. Display results immediately
3. Ask user to confirm before proceeding
4. Adjust testing strategy based on findings

## Critical Technologies & CVEs to Watch

### High Risk (Immediate Action)
- **jQuery < 3.0.0** (CVE-2015-9251, CVE-2020-11022)
- **PHP < 7.4** (multiple RCE vulnerabilities)
- **nginx with known vulnerable modules**
- **Outdated SSL/TLS configurations**

### Medium Risk
- **Bootstrap < 4.0** (XSS vulnerabilities)
- **React/Vue/Angular outdated versions**
- **Missing security headers**

### Low Risk
- **Minor version mismatches**
- **Cosmetic issues**

## Reporting Integration

Tech stack findings integrated into main report:
1. **Executive Summary**: Tech stack overview with risk score
2. **Detailed Analysis**: Each component with version and CVEs
3. **Testing Strategy**: How findings influenced test plan
4. **Remediation Priority**: Based on component criticality

## Example Output

```
TECH STACK SCAN: https://target.com
====================================
Risk Score: 65/100 (HIGH)

DETECTED:
- Web Server: nginx/1.18.0
- Backend: PHP 7.2 + Yii2
- JavaScript: jQuery 1.7.2 (CRITICAL)
- Security: Missing CSP, Weak HSTS

CVEs IDENTIFIED:
- CVE-2015-9251: jQuery XSS (MEDIUM)
- CVE-2019-11043: PHP-FPM RCE (HIGH)
- CVE-2021-23017: nginx DNS (MEDIUM)

RECOMMENDED TESTS:
1. jQuery XSS exploitation
2. PHP-FPM RCE testing
3. Yii2-specific SQLi testing
4. nginx buffer overflow checks
```

## Tools & Dependencies

### Required Tools
```bash
# Core tools
curl
openssl
python3

# Optional (enhanced detection)
whatweb
nmap
wappalyzer-cli
```

### Installation
```bash
cd /home/lilikzone/Documents/secuirty/SMX
chmod +x tools/tech_stack_scanner.py
pip3 install -r requirements.txt  # if any Python deps
```

## Success Metrics

- **Accuracy**: Correctly identify 90%+ of tech stack
- **Speed**: Complete scan under 60 seconds
- **Actionable**: Provide specific CVE references
- **Integration**: Seamless with existing SMX workflow

## Troubleshooting

### Common Issues
1. **Target blocks scanning**: Use stealth options, random delays
2. **False positives**: Verify with multiple detection methods
3. **Version ambiguity**: Report range or "likely version"

### Fallback Strategies
If automated scan fails:
1. Manual inspection of headers/HTML
2. Check archive.org for older versions
3. Use OSINT to find tech stack info
4. Educated guessing based on patterns

## Updates & Maintenance

- **Monthly**: Update CVE database
- **Quarterly**: Add new technology detection
- **As needed**: Fix detection methods for changed patterns

---

**Implementation Note**: This steering should be loaded FIRST in any pentesting session to ensure tech stack awareness guides all subsequent testing.