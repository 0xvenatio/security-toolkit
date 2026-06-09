#!/bin/bash
# recon.sh — Automated reconnaissance pipeline
# Usage: ./recon.sh <domain>

set -euo pipefail

DOMAIN="${1:?Usage: $0 <domain>}"
OUTDIR="recon_${DOMAIN}_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"/{subdomains,ports,urls,js,vulns}

echo "═══════════════════════════════════════════"
echo "  🔍 Recon Pipeline: $DOMAIN"
echo "═══════════════════════════════════════════"

# ─── 1. Subdomain Enumeration ───
echo "[1/6] Subdomain Enumeration..."

# crt.sh
curl -s "https://crt.sh/?q=%.$DOMAIN&output=json" 2>/dev/null \
    | jq -r '.[].name_value' 2>/dev/null \
    | sort -u > "$OUTDIR/subdomains/crtsh.txt" || true

# DNS brute-force
SUBS="www mail ftp smtp pop imap webmail admin panel api dev staging test beta demo app
mobile static cdn assets img images media files docs wiki help support git jenkins build
deploy db database mysql postgres mongo redis auth login sso shop store blog news chat
vpn gateway crm intranet internal old backup legacy v1 v2 v3 graphql ws"

for sub in $SUBS; do
    if host "$sub.$DOMAIN" &>/dev/null; then
        echo "$sub.$DOMAIN"
    fi
done > "$OUTDIR/subdomains/bruteforce.txt" 2>/dev/null || true

# Merge & dedupe
cat "$OUTDIR/subdomains/"*.txt 2>/dev/null | sort -u > "$OUTDIR/subdomains/all.txt"
echo "  Found $(wc -l < "$OUTDIR/subdomains/all.txt") subdomains"

# ─── 2. DNS Resolution ───
echo "[2/6] DNS Resolution..."
while read -r sub; do
    ip=$(dig +short "$sub" A 2>/dev/null | head -1)
    if [ -n "$ip" ]; then
        echo "$sub,$ip"
    fi
done < "$OUTDIR/subdomains/all.txt" > "$OUTDIR/subdomains/resolved.txt"
echo "  Resolved $(wc -l < "$OUTDIR/subdomains/resolved.txt") subdomains"

# ─── 3. Port Scanning ───
echo "[3/6] Port Scanning..."
while IFS=',' read -r sub ip; do
    # Top ports only
    ports=$(nmap -Pn -T4 --top-ports 100 -oG - "$ip" 2>/dev/null \
        | grep "Ports:" | sed 's/.*Ports: //' | tr ',' '\n' \
        | grep "open" | awk -F'/' '{print $1}' | tr '\n' ',' || true)
    if [ -n "$ports" ]; then
        echo "$sub ($ip): $ports"
    fi
done < "$OUTDIR/subdomains/resolved.txt" > "$OUTDIR/ports/open_ports.txt"
echo "  Scanned $(wc -l < "$OUTDIR/subdomains/resolved.txt") hosts"

# ─── 4. URL Discovery ───
echo "[4/6] URL Discovery..."
while read -r sub; do
    # robots.txt
    curl -s "https://$sub/robots.txt" 2>/dev/null \
        | grep -i "allow\|disallow" | awk '{print $2}' >> "$OUTDIR/urls/robots.txt" || true
    
    # sitemap.xml
    curl -s "https://$sub/sitemap.xml" 2>/dev/null \
        | grep -oP '<loc>\K[^<]+' >> "$OUTDIR/urls/sitemap.txt" || true
done < "$OUTDIR/subdomains/all.txt"

# Merge URLs
cat "$OUTDIR/urls/"*.txt 2>/dev/null | sort -u > "$OUTDIR/urls/all.txt"
echo "  Found $(wc -l < "$OUTDIR/urls/all.txt") URLs"

# ─── 5. Technology Detection ───
echo "[5/6] Technology Detection..."
while read -r sub; do
    headers=$(curl -sI "https://$sub" 2>/dev/null || true)
    server=$(echo "$headers" | grep -i "^server:" | head -1 || true)
    powered=$(echo "$headers" | grep -i "^x-powered-by:" | head -1 || true)
    if [ -n "$server" ] || [ -n "$powered" ]; then
        echo "$sub | $server | $powered"
    fi
done < "$OUTDIR/subdomains/all.txt" > "$OUTDIR/tech/headers.txt"
echo "  Detected tech for $(wc -l < "$OUTDIR/tech/headers.txt") hosts"

# ─── 6. Quick Vuln Checks ───
echo "[6/6] Quick Vulnerability Checks..."

# Check interesting paths
PATHS=".env .git/HEAD .git/config wp-config.php.bak phpinfo.php server-status
admin debug actuator swagger.json openapi.json graphql .DS_Store"

for sub in $(head -20 "$OUTDIR/subdomains/all.txt"); do
    for path in $PATHS; do
        status=$(curl -s -o /dev/null -w "%{http_code}" "https://$sub/$path" 2>/dev/null || echo "000")
        if [ "$status" = "200" ]; then
            echo "  [!] https://$sub/$path → $status"
            echo "https://$sub/$path → $status" >> "$OUTDIR/vulns/interesting_paths.txt"
        fi
    done
done

# ─── Summary ───
echo ""
echo "═══════════════════════════════════════════"
echo "  ✅ Recon Complete: $OUTDIR"
echo "═══════════════════════════════════════════"
echo "  📁 Subdomains:  $(wc -l < "$OUTDIR/subdomains/all.txt")"
echo "  📁 Resolved:    $(wc -l < "$OUTDIR/subdomains/resolved.txt")"
echo "  📁 URLs:        $(wc -l < "$OUTDIR/urls/all.txt")"
echo "  📁 Interesting: $(wc -l < "$OUTDIR/vulns/interesting_paths.txt" 2>/dev/null || echo 0)"
echo ""
echo "  Output: $OUTDIR/"
