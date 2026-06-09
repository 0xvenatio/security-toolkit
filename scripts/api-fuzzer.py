#!/usr/bin/env python3
"""
api-fuzzer.py — REST API Security Fuzzer
Tests for IDOR, auth bypass, parameter tampering, mass assignment
Usage: python api-fuzzer.py -u https://api.target.com/v1 -w wordlist.txt
"""
import argparse
import json
import sys
import asyncio
import aiohttp
from urllib.parse import urljoin, urlparse, urlencode, parse_qs
from typing import List, Dict, Optional
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Finding:
    type: str
    severity: str
    title: str
    url: str
    detail: str
    poc: str = ""
    request: str = ""
    response_snippet: str = ""


class APIFuzzer:
    """REST API security fuzzer."""

    def __init__(self, base_url: str, headers: dict = None, cookies: dict = None):
        self.base_url = base_url.rstrip("/")
        self.headers = headers or {"User-Agent": "Mozilla/5.0 API-Fuzzer/1.0"}
        self.cookies = cookies or {}
        self.findings: List[Finding] = []
        self.timeout = aiohttp.ClientTimeout(total=15)

    async def run_all(self, endpoints: List[str] = None):
        """Run all fuzzing modules."""
        print(f"\n🎯 Target: {self.base_url}")
        print("=" * 50)

        async with aiohttp.ClientSession(
            timeout=self.timeout,
            headers=self.headers,
            cookies=self.cookies,
        ) as session:
            # Discover endpoints if none provided
            if not endpoints:
                endpoints = await self._discover_endpoints(session)

            print(f"\n📊 Endpoints: {len(endpoints)}")

            # Run modules
            await self._fuzz_idor(session, endpoints)
            await self._fuzz_auth_bypass(session, endpoints)
            await self._fuzz_method_override(session, endpoints)
            await self._fuzz_mass_assignment(session, endpoints)
            await self._fuzz_rate_limiting(session, endpoints)
            await self._fuzz_error_messages(session, endpoints)

        self._print_results()
        return self.findings

    async def _discover_endpoints(self, session: aiohttp.ClientSession) -> List[str]:
        """Discover API endpoints."""
        endpoints = []
        common_paths = [
            "/api", "/api/v1", "/api/v2", "/v1", "/v2",
            "/api/users", "/api/user", "/api/me", "/api/profile",
            "/api/admin", "/api/config", "/api/settings",
            "/api/health", "/api/status", "/api/info",
            "/api/docs", "/api/swagger", "/swagger.json", "/openapi.json",
            "/graphql",
        ]

        sem = asyncio.Semaphore(10)
        async def check(path):
            async with sem:
                try:
                    url = urljoin(self.base_url, path)
                    async with session.get(url, allow_redirects=False) as resp:
                        if resp.status not in (404, 405, 502, 503):
                            endpoints.append(path)
                            print(f"  [+] {resp.status} {path}")
                except Exception:
                    pass

        await asyncio.gather(*[check(p) for p in common_paths])
        return endpoints

    async def _fuzz_idor(self, session: aiohttp.ClientSession, endpoints: List[str]):
        """Test for IDOR vulnerabilities."""
        print("\n🔍 Testing IDOR...")

        id_params = ["id", "user_id", "uid", "account_id", "profile_id", "order_id"]

        for ep in endpoints:
            url = urljoin(self.base_url, ep)

            # Test GET parameters
            for param in id_params:
                for test_id in ["1", "2", "0", "99999", "-1"]:
                    try:
                        test_url = f"{url}?{param}={test_id}"
                        async with session.get(test_url) as resp:
                            if resp.status == 200:
                                body = await resp.text()
                                if len(body) > 50 and "error" not in body.lower()[:100]:
                                    self.findings.append(Finding(
                                        type="IDOR",
                                        severity="HIGH",
                                        title=f"Potential IDOR in {ep}?{param}",
                                        url=test_url,
                                        detail=f"Parameter '{param}' returns data for id={test_id}",
                                        poc=f"GET {test_url}",
                                        request=f"GET {test_url} HTTP/1.1",
                                        response_snippet=body[:200],
                                    ))
                                    print(f"  [!] IDOR: {ep}?{param}={test_id}")
                                    break
                    except Exception:
                        continue

            # Test path-based IDs
            parts = ep.rstrip("/").split("/")
            for i, part in enumerate(parts):
                if part.isdigit():
                    for alt_id in ["1", "2", "0"]:
                        alt_parts = parts.copy()
                        alt_parts[i] = alt_id
                        alt_url = urljoin(self.base_url, "/".join(alt_parts))
                        try:
                            async with session.get(alt_url) as resp:
                                if resp.status == 200:
                                    body = await resp.text()
                                    if len(body) > 50:
                                        self.findings.append(Finding(
                                            type="IDOR",
                                            severity="HIGH",
                                            title=f"Path-based IDOR: {ep}",
                                            url=alt_url,
                                            detail=f"Changing path segment {part} → {alt_id} returns data",
                                            poc=f"GET {alt_url}",
                                        ))
                                        print(f"  [!] Path IDOR: {ep} → {'/'.join(alt_parts)}")
                                        break
                        except Exception:
                            continue

    async def _fuzz_auth_bypass(self, session: aiohttp.ClientSession, endpoints: List[str]):
        """Test for authentication bypass."""
        print("\n🔓 Testing Auth Bypass...")

        bypass_headers = [
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Original-URL": "/admin"},
            {"X-Rewrite-URL": "/admin"},
            {"X-Custom-IP-Authorization": "127.0.0.1"},
            {"X-Real-IP": "127.0.0.1"},
            {"X-Forwarded-Host": "localhost"},
        ]

        admin_paths = ["/admin", "/api/admin", "/dashboard", "/internal", "/management"]

        for path in admin_paths:
            url = urljoin(self.base_url, path)

            # Check if admin path exists
            try:
                async with session.get(url) as resp:
                    if resp.status in (401, 403):
                        # Try bypass headers
                        for headers in bypass_headers:
                            try:
                                async with session.get(url, headers=headers) as bypass_resp:
                                    if bypass_resp.status == 200:
                                        self.findings.append(Finding(
                                            type="AUTH_BYPASS",
                                            severity="CRITICAL",
                                            title=f"Auth bypass via {list(headers.keys())[0]}",
                                            url=url,
                                            detail=f"Header {headers} bypasses {resp.status} auth",
                                            poc=f"GET {url}\n{list(headers.keys())[0]}: {list(headers.values())[0]}",
                                        ))
                                        print(f"  [!] Auth bypass: {path} via {list(headers.keys())[0]}")
                                        return
                            except Exception:
                                continue
            except Exception:
                continue

    async def _fuzz_method_override(self, session: aiohttp.ClientSession, endpoints: List[str]):
        """Test HTTP method override."""
        print("\n🔄 Testing Method Override...")

        override_headers = [
            "X-HTTP-Method-Override",
            "X-HTTP-Method",
            "X-Method-Override",
        ]

        for ep in endpoints[:10]:
            url = urljoin(self.base_url, ep)
            for header in override_headers:
                for method in ["DELETE", "PUT", "PATCH"]:
                    try:
                        headers = {header: method}
                        async with session.get(url, headers=headers) as resp:
                            if resp.status not in (404, 405, 403):
                                body = await resp.text()
                                if len(body) > 20:
                                    self.findings.append(Finding(
                                        type="METHOD_OVERRIDE",
                                        severity="MEDIUM",
                                        title=f"HTTP method override: {ep}",
                                        url=url,
                                        detail=f"{header}: {method} accepted",
                                        poc=f"GET {url}\n{header}: {method}",
                                    ))
                                    print(f"  [!] Method override: {ep} ({header}: {method})")
                    except Exception:
                        continue

    async def _fuzz_mass_assignment(self, session: aiohttp.ClientSession, endpoints: List[str]):
        """Test for mass assignment vulnerabilities."""
        print("\n📦 Testing Mass Assignment...")

        extra_fields = {
            "role": "admin",
            "is_admin": True,
            "admin": True,
            "permissions": "all",
            "verified": True,
            "active": True,
            "price": 0,
            "discount": 100,
        }

        for ep in endpoints:
            if any(kw in ep.lower() for kw in ["user", "profile", "account", "register", "update"]):
                url = urljoin(self.base_url, ep)
                for field, value in extra_fields.items():
                    try:
                        # Try POST with extra field
                        data = {"username": "test", "email": "test@test.com", field: value}
                        async with session.post(url, json=data) as resp:
                            if resp.status in (200, 201):
                                body = await resp.text()
                                if field in body and str(value) in body:
                                    self.findings.append(Finding(
                                        type="MASS_ASSIGNMENT",
                                        severity="HIGH",
                                        title=f"Mass assignment: {field}={value} on {ep}",
                                        url=url,
                                        detail=f"Extra field '{field}' accepted and reflected",
                                        poc=f"POST {url}\n{json.dumps(data)}",
                                    ))
                                    print(f"  [!] Mass assignment: {ep} ({field}={value})")
                    except Exception:
                        continue

    async def _fuzz_rate_limiting(self, session: aiohttp.ClientSession, endpoints: List[str]):
        """Test for missing rate limiting."""
        print("\n⏱️ Testing Rate Limiting...")

        auth_paths = ["/login", "/api/auth", "/api/login", "/signup", "/api/register", "/forgot-password"]

        for path in auth_paths:
            url = urljoin(self.base_url, path)
            try:
                responses = []
                for _ in range(15):
                    async with session.post(url, json={"username": "test", "password": "test"}) as resp:
                        responses.append(resp.status)

                # If all requests went through (no 429), rate limiting may be missing
                if all(s != 429 for s in responses):
                    self.findings.append(Finding(
                        type="RATE_LIMITING",
                        severity="MEDIUM",
                        title=f"Missing rate limiting: {path}",
                        url=url,
                        detail=f"15 rapid requests, no 429 response. Statuses: {set(responses)}",
                        poc=f"POST {url} x15 → no rate limit",
                    ))
                    print(f"  [!] No rate limit: {path}")
            except Exception:
                continue

    async def _fuzz_error_messages(self, session: aiohttp.ClientSession, endpoints: List[str]):
        """Test for verbose error messages."""
        print("\n💬 Testing Error Messages...")

        error_triggers = [
            ("'", "SQL syntax error"),
            ('"', "Parse error"),
            ("{{7*7}}", "Template injection"),
            ("${7*7}", "SSTI"),
            ("<script>", "XSS reflection"),
            ("../../../../etc/passwd", "Path traversal"),
        ]

        for ep in endpoints[:5]:
            url = urljoin(self.base_url, ep)
            for payload, expected in error_triggers:
                try:
                    test_url = f"{url}?test={payload}"
                    async with session.get(test_url) as resp:
                        body = await resp.text().lower()
                        error_indicators = [
                            "stack trace", "traceback", "exception",
                            "syntax error", "mysql", "postgresql", "sqlite",
                            "internal server error", "debug", "file not found",
                        ]
                        for indicator in error_indicators:
                            if indicator in body:
                                self.findings.append(Finding(
                                    type="INFO_DISCLOSURE",
                                    severity="LOW",
                                    title=f"Verbose error: {ep}",
                                    url=test_url,
                                    detail=f"Payload '{payload}' triggered '{indicator}' in response",
                                    poc=f"GET {test_url}",
                                ))
                                print(f"  [!] Verbose error: {ep} ({indicator})")
                                break
                except Exception:
                    continue

    def _print_results(self):
        """Print fuzzing results."""
        print("\n" + "=" * 50)
        print(f"📊 Results: {len(self.findings)} findings")
        print("=" * 50)

        severity_count = {}
        for f in self.findings:
            severity_count[f.severity] = severity_count.get(f.severity, 0) + 1

        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            count = severity_count.get(sev, 0)
            if count:
                emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}[sev]
                print(f"  {emoji} {sev}: {count}")

        if self.findings:
            print(f"\n{'Type':20s} {'Severity':10s} {'Title'}")
            print("-" * 70)
            for f in self.findings:
                print(f"{f.type:20s} {f.severity:10s} {f.title}")

    def save_report(self, filename: str = None):
        """Save findings to JSON."""
        filename = filename or f"api_fuzz_{datetime.now():%Y%m%d_%H%M%S}.json"
        report = {
            "target": self.base_url,
            "timestamp": datetime.now().isoformat(),
            "findings": [
                {
                    "type": f.type,
                    "severity": f.severity,
                    "title": f.title,
                    "url": f.url,
                    "detail": f.detail,
                    "poc": f.poc,
                    "request": f.request,
                    "response_snippet": f.response_snippet,
                }
                for f in self.findings
            ],
        }
        with open(filename, "w") as fh:
            json.dump(report, fh, indent=2)
        print(f"\n📄 Report saved: {filename}")


async def main():
    parser = argparse.ArgumentParser(description="REST API Security Fuzzer")
    parser.add_argument("-u", "--url", required=True, help="Base API URL")
    parser.add_argument("-w", "--wordlist", help="Endpoint wordlist file")
    parser.add_argument("-H", "--header", action="append", help="Custom header (Key: Value)")
    parser.add_argument("-o", "--output", help="Output report file")
    args = parser.parse_args()

    # Parse headers
    headers = {}
    if args.header:
        for h in args.header:
            key, val = h.split(":", 1)
            headers[key.strip()] = val.strip()

    # Load endpoints
    endpoints = None
    if args.wordlist:
        with open(args.wordlist) as f:
            endpoints = [line.strip() for line in f if line.strip()]

    fuzzer = APIFuzzer(args.url, headers)
    await fuzzer.run_all(endpoints)
    fuzzer.save_report(args.output)


if __name__ == "__main__":
    asyncio.run(main())
