#!/bin/bash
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
