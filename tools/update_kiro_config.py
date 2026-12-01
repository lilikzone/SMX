#!/usr/bin/env python3
"""
Update Kiro configuration to prioritize tech stack scanning
"""

import os
import json
import shutil
from pathlib import Path

def update_steering_priority():
    """Update steering files to put tech-stack-first at beginning"""
    smx_dir = Path("/home/lilikzone/Documents/secuirty/SMX")
    steering_dir = smx_dir / "steering"
    
    # Check if tech-stack-first steering exists
    tech_stack_file = steering_dir / "00-tech-stack-first.md"
    if not tech_stack_file.exists():
        print("[!] Tech stack steering file not found")
        return False
    
    # List all steering files
    steering_files = list(steering_dir.glob("*.md"))
    
    # Sort by name to see current order
    steering_files.sort()
    
    print("Current steering order:")
    for i, file in enumerate(steering_files):
        print(f"  {i+1}. {file.name}")
    
    # Ensure 00-tech-stack-first.md is first
    current_first = steering_files[0].name if steering_files else ""
    
    if current_first != "00-tech-stack-first.md":
        print("[*] Reordering steering files...")
        
        # Rename other files to push them down
        for file in steering_files:
            if file.name != "00-tech-stack-first.md":
                # Check if starts with number
                if file.name[:2].isdigit():
                    current_num = int(file.name[:2])
                    new_num = current_num + 1
                    new_name = f"{new_num:02d}{file.name[2:]}"
                    new_path = steering_dir / new_name
                    
                    # Handle naming conflicts
                    counter = 1
                    while new_path.exists():
                        new_name = f"{new_num:02d}{file.name[2:-3]}_{counter}.md"
                        new_path = steering_dir / new_name
                        counter += 1
                    
                    shutil.move(str(file), str(new_path))
                    print(f"  Renamed: {file.name} -> {new_name}")
    
    print("[✓] Steering priority updated")
    return True

def create_kiro_hook():
    """Create Kiro hook for auto tech stack scanning"""
    kiro_hooks_dir = Path.home() / ".kiro" / "hooks"
    
    # Ensure directory exists
    kiro_hooks_dir.mkdir(parents=True, exist_ok=True)
    
    hook_content = """# Auto tech stack scanning hook
# Runs when user mentions a target URL

HOOK_EVENT: message_received
HOOK_TRIGGER: target_url_detected

PATTERNS:
- https?://[^\\s]+
- target:.*http
- scan.*http
- test.*http

ACTION: |
  # Extract URL from message
  URL=$(echo "$HOOK_MESSAGE" | grep -o 'https\\?://[^[:space:]]*' | head -1)
  
  if [ -n "$URL" ]; then
    echo "HOOK_INSTRUCTION: Detected target URL: $URL"
    echo "HOOK_INSTRUCTION: Running tech stack scan first..."
    echo "HOOK_INSTRUCTION: Use command: python3 /home/lilikzone/Documents/secuirty/SMX/tools/tech_stack_scanner.py \"$URL\""
    echo "HOOK_INSTRUCTION: Review tech stack before proceeding with other tests."
  fi
"""
    
    hook_file = kiro_hooks_dir / "tech-stack-first.hook"
    with open(hook_file, 'w') as f:
        f.write(hook_content)
    
    print(f"[✓] Created Kiro hook: {hook_file}")
    return True

def update_workflow_template():
    """Update SMX workflow templates"""
    smx_dir = Path("/home/lilikzone/Documents/secuirty/SMX")
    
    # Create workflow template
    workflow_template = {
        "name": "SMX Tech-First Pentest",
        "description": "Complete pentest with tech stack scanning first",
        "steps": [
            {
                "name": "tech-stack-scan",
                "agent": "wf-planner",
                "prompt": "Run tech stack scanner on target: {{target_url}}. Analyze web server, frameworks, languages, and identify CVEs.",
                "tools": ["execute_bash"],
                "timeout": 300
            },
            {
                "name": "recon-based-on-tech",
                "agent": "wf-planner",
                "prompt": "Based on tech stack findings, perform targeted reconnaissance. Focus on technologies detected.",
                "depends_on": ["tech-stack-scan"]
            },
            {
                "name": "vulnerability-testing",
                "agent": "wf-coder",
                "prompt": "Perform vulnerability testing focusing on CVEs identified in tech stack. Test framework-specific vulnerabilities.",
                "depends_on": ["recon-based-on-tech"]
            },
            {
                "name": "validation-reporting",
                "agent": "semantic_reviewer",
                "prompt": "Validate findings and generate comprehensive report with tech stack analysis.",
                "depends_on": ["vulnerability-testing"]
            }
        ]
    }
    
    workflow_file = smx_dir / "workflows" / "tech-first-pentest.workflow.json"
    workflow_file.parent.mkdir(exist_ok=True)
    
    with open(workflow_file, 'w') as f:
        json.dump(workflow_template, f, indent=2)
    
    print(f"[✓] Created workflow template: {workflow_file}")
    return True

def create_setup_script():
    """Create setup script for users"""
    smx_dir = Path("/home/lilikzone/Documents/secuirty/SMX")
    
    setup_script = """#!/bin/bash
# SMX Tech-First Setup Script

echo "Setting up SMX Tech-First Scanning..."

# 1. Make scanner executable
chmod +x tools/tech_stack_scanner.py

# 2. Test scanner
echo "Testing tech stack scanner..."
python3 tools/tech_stack_scanner.py https://example.com --test

# 3. Update steering priority
python3 tools/update_kiro_config.py

# 4. Create Kiro hooks (optional)
read -p "Create Kiro hooks for auto-scanning? (y/n): " create_hooks
if [[ $create_hooks == "y" || $create_hooks == "Y" ]]; then
    python3 tools/update_kiro_config.py --create-hooks
fi

echo ""
echo "Setup complete!"
echo ""
echo "Usage:"
echo "  python3 tools/tech_stack_scanner.py <target_url>"
echo "  python3 tools/tech_stack_scanner.py <target_url> report.txt"
echo ""
echo "Example workflow:"
echo "  1. python3 tools/tech_stack_scanner.py https://target.com"
echo "  2. Review tech stack and CVEs"
echo "  3. Plan targeted tests based on findings"
echo "  4. Run specific vulnerability tests"
"""

    setup_file = smx_dir / "setup_tech_first.sh"
    with open(setup_file, 'w') as f:
        f.write(setup_script)
    
    os.chmod(setup_file, 0o755)
    
    print(f"[✓] Created setup script: {setup_file}")
    return True

def main():
    print("=" * 60)
    print("SMX Tech-First Configuration Updater")
    print("=" * 60)
    
    # Update steering priority
    print("\n[1/4] Updating steering priority...")
    if update_steering_priority():
        print("  [✓] Done")
    else:
        print("  [!] Failed")
    
    # Create Kiro hook
    print("\n[2/4] Creating Kiro hook...")
    if create_kiro_hook():
        print("  [✓] Done")
    else:
        print("  [!] Failed")
    
    # Create workflow template
    print("\n[3/4] Creating workflow template...")
    if update_workflow_template():
        print("  [✓] Done")
    else:
        print("  [!] Failed")
    
    # Create setup script
    print("\n[4/4] Creating setup script...")
    if create_setup_script():
        print("  [✓] Done")
    else:
        print("  [!] Failed")
    
    print("\n" + "=" * 60)
    print("Configuration complete!")
    print("\nNext steps:")
    print("1. Run: chmod +x tools/tech_stack_scanner.py")
    print("2. Test: python3 tools/tech_stack_scanner.py https://example.com")
    print("3. Use setup: ./setup_tech_first.sh")
    print("\nThe tech stack scanner will now run FIRST in all pentests.")
    print("=" * 60)

if __name__ == "__main__":
    main()