#!/usr/bin/env python3
"""
subdomain-takeover.py — Check for subdomain takeover vulnerabilities
Usage: python subdomain-takeover.py -d target.com
       python subdomain-takeover.py -f subdomains.txt
"""
import argparse
import asyncio
import aiohttp
import json
import sys
from typing import List, Dict, Tuple
from dataclasses import dataclass
from datetime import datetime

# Fingerprints for vulnerable services
FINGERPRINTS = {
    "github": {
        "cname": ["github.io", "github.map.fastly.net"],
        "body": ["There isn't a GitHub Pages site here.", "For root URLs (like http://example.com/) you must provide an index.html file"],
        "service": "GitHub Pages",
        "bounty": "$50-$500",
    },
    "heroku": {
        "cname": ["herokudns.com", "herokussl.com", "herokuapp.com"],
        "body": ["No such app", "no-hierarchical-name"],
        "service": "Heroku",
        "bounty": "$100-$500",
    },
    "shopify": {
        "cname": ["myshopify.com"],
        "body": ["Sorry, this shop is currently unavailable.", "Only one step left!"],
        "service": "Shopify",
        "bounty": "$500-$2000",
    },
    "fastly": {
        "cname": ["fastly.net", "global.ssl.fastly.net", "a]global-ssl.fastly.net"],
        "body": ["Fastly error: unknown domain"],
        "service": "Fastly",
        "bounty": "$100-$500",
    },
    "pantheon": {
        "cname": ["pantheonsite.io"],
        "body": ["404 error unknown site!", "The gods are wise"],
        "service": "Pantheon",
        "bounty": "$100-$500",
    },
    "tumblr": {
        "cname": ["domains.tumblr.com"],
        "body": ["Whatever you were looking for doesn't currently exist at this address"],
        "service": "Tumblr",
        "bounty": "$50-$200",
    },
    "wordpress": {
        "cname": ["wordpress.com"],
        "body": ["Do you want to register"],
        "service": "WordPress.com",
        "bounty": "$50-$200",
    },
    "azure": {
        "cname": ["azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net"],
        "body": ["Azure Web App - Your web app is running and waiting for your content"],
        "service": "Microsoft Azure",
        "bounty": "$200-$1000",
    },
    "aws_s3": {
        "cname": ["s3.amazonaws.com"],
        "body": ["NoSuchBucket", "The specified bucket does not exist"],
        "service": "AWS S3",
        "bounty": "$100-$500",
    },
    "cloudfront": {
        "cname": ["cloudfront.net"],
        "body": ["Bad request", "ERROR: The request could not be satisfied"],
        "service": "AWS CloudFront",
        "bounty": "$100-$500",
    },
    "google_cloud": {
        "cname": ["c.storage.googleapis.com", "storage.googleapis.com"],
        "body": ["NoSuchBucket", "The specified bucket does not exist"],
        "service": "Google Cloud Storage",
        "bounty": "$100-$500",
    },
    "ghost": {
        "cname": ["ghost.io"],
        "body": ["The thing you were looking for is no longer here"],
        "service": "Ghost",
        "bounty": "$50-$200",
    },
    "surge": {
        "cname": ["surge.sh"],
        "body": ["project not found"],
        "service": "Surge.sh",
        "bounty": "$50-$200",
    },
    "netlify": {
        "cname": ["netlify.com"],
        "body": ["Not Found - Request ID"],
        "service": "Netlify",
        "bounty": "$50-$200",
    },
    "fly": {
        "cname": ["fly.dev", "edgeapp.net"],
        "body": ["404 Not Found", "The app could not be found"],
        "service": "Fly.io",
        "bounty": "$100-$500",
    },
    "vercel": {
        "cname": ["vercel.app", "now.sh"],
        "body": ["The deployment could not be found"],
        "service": "Vercel",
        "bounty": "$50-$200",
    },
}


@dataclass
class TakeoverResult:
    subdomain: str
    vulnerable: bool
    service: str
    cname: str
    evidence: str
    bounty: str = ""


class SubdomainTakeoverChecker:
    """Check subdomains for takeover vulnerabilities."""

    def __init__(self):
        self.results: List[TakeoverResult] = []

    async def check_list(self, subdomains: List[str]) -> List[TakeoverResult]:
        """Check a list of subdomains."""
        self.results.clear()
        
        print(f"\n🔍 Checking {len(subdomains)} subdomains for takeover...")
        print("=" * 60)

        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=10),
            headers={"User-Agent": "Mozilla/5.0"}
        ) as session:
            sem = asyncio.Semaphore(20)
            tasks = [self._check_one(sem, session, sub) for sub in subdomains]
            await asyncio.gather(*tasks)

        self._print_results()
        return self.results

    async def _check_one(self, sem: asyncio.Semaphore, session: aiohttp.ClientSession, subdomain: str):
        """Check single subdomain."""
        async with sem:
            # Check HTTP response
            for proto in ["https", "http"]:
                try:
                    url = f"{proto}://{subdomain}"
                    async with session.get(url, allow_redirects=True, ssl=False) as resp:
                        body = await resp.text()
                        status = resp.status

                        # Check fingerprints
                        for service_name, fp in FINGERPRINTS.items():
                            for pattern in fp["body"]:
                                if pattern.lower() in body.lower():
                                    result = TakeoverResult(
                                        subdomain=subdomain,
                                        vulnerable=True,
                                        service=fp["service"],
                                        cname=subdomain,
                                        evidence=f"Body contains: '{pattern}'",
                                        bounty=fp.get("bounty", ""),
                                    )
                                    self.results.append(result)
                                    print(f"  🔴 VULN: {subdomain} → {fp['service']} ({fp.get('bounty', '')})")
                                    return

                except aiohttp.ClientConnectorError:
                    # Connection refused — might be dangling CNAME
                    pass
                except Exception:
                    pass

            # Check CNAME records
            try:
                import socket
                cname = socket.getfqdn(subdomain)
                if cname != subdomain:
                    for service_name, fp in FINGERPRINTS.items():
                        for cname_pattern in fp["cname"]:
                            if cname_pattern in cname:
                                # CNAME points to vulnerable service
                                try:
                                    async with session.get(f"https://{subdomain}", ssl=False) as resp:
                                        pass
                                except aiohttp.ClientConnectorError:
                                    # Domain exists but service doesn't — takeover!
                                    result = TakeoverResult(
                                        subdomain=subdomain,
                                        vulnerable=True,
                                        service=fp["service"],
                                        cname=cname,
                                        evidence=f"CNAME → {cname} (service not claimed)",
                                        bounty=fp.get("bounty", ""),
                                    )
                                    self.results.append(result)
                                    print(f"  🔴 VULN: {subdomain} → CNAME {cname} ({fp['service']})")
                                    return
            except Exception:
                pass

    def _print_results(self):
        """Print results summary."""
        vuln = [r for r in self.results if r.vulnerable]
        safe = [r for r in self.results if not r.vulnerable]

        print("\n" + "=" * 60)
        print(f"📊 Results: {len(vuln)} vulnerable / {len(self.results)} total")
        print("=" * 60)

        if vuln:
            print("\n🔴 VULNERABLE:")
            for r in vuln:
                print(f"  {r.subdomain:40s} → {r.service:20s} ({r.bounty})")
        else:
            print("\n✅ No takeover vulnerabilities found.")

    def save_report(self, filename: str = None):
        """Save results to JSON."""
        filename = filename or f"takeover_{datetime.now():%Y%m%d_%H%M%S}.json"
        report = {
            "timestamp": datetime.now().isoformat(),
            "total_checked": len(self.results),
            "vulnerable": [r for r in self.results if r.vulnerable],
            "results": [
                {
                    "subdomain": r.subdomain,
                    "vulnerable": r.vulnerable,
                    "service": r.service,
                    "cname": r.cname,
                    "evidence": r.evidence,
                    "bounty": r.bounty,
                }
                for r in self.results
            ],
        }
        with open(filename, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n📄 Report saved: {filename}")


async def main():
    parser = argparse.ArgumentParser(description="Subdomain Takeover Checker")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-d", "--domain", help="Domain to enumerate and check")
    group.add_argument("-f", "--file", help="File with subdomains (one per line)")
    parser.add_argument("-o", "--output", help="Output report file")
    args = parser.parse_args()

    if args.file:
        with open(args.file) as f:
            subdomains = [line.strip() for line in f if line.strip()]
    else:
        # Basic subdomain list for the domain
        common = ["www", "mail", "ftp", "api", "dev", "staging", "test", "blog",
                   "shop", "app", "admin", "cdn", "static", "media", "docs"]
        subdomains = [f"{s}.{args.domain}" for s in common]

    checker = SubdomainTakeoverChecker()
    await checker.check_list(subdomains)
    checker.save_report(args.output)


if __name__ == "__main__":
    asyncio.run(main())
