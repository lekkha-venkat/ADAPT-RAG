"""
ADAPT Web Crawler & Attack Surface Discovery Service.

Asynchronously crawls target websites, discovers endpoints, checks API schemas,
and performs automated non-invasive security header & configuration analysis in parallel.
"""

import re
import asyncio
import logging
from typing import Dict, Any, List, Set, Optional
from urllib.parse import urljoin, urlparse
import httpx

logger = logging.getLogger(__name__)

# Common sensitive or administrative endpoint paths to probe
COMMON_PROBE_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/docs",
    "/api/v1",
    "/api",
    "/health",
    "/metrics",
    "/admin",
    "/login",
    "/auth",
    "/.env",
    "/.git/HEAD",
]

# Essential security headers to evaluate
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "title": "Missing HTTP Strict Transport Security (HSTS) Header",
        "severity": "medium",
        "cvss": 5.3,
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-319",
        "remediation": "Enforce HTTPS by adding the `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` header.",
    },
    "Content-Security-Policy": {
        "title": "Missing Content Security Policy (CSP)",
        "severity": "medium",
        "cvss": 6.1,
        "owasp": "A03:2021-Injection",
        "cwe": "CWE-79",
        "remediation": "Define a robust Content Security Policy (CSP) header to restrict external scripts, styles, and frames (e.g. `default-src 'self'`).",
    },
    "X-Frame-Options": {
        "title": "Missing Anti-Clickjacking Header (X-Frame-Options)",
        "severity": "low",
        "cvss": 4.3,
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-1021",
        "remediation": "Set `X-Frame-Options: DENY` or `X-Frame-Options: SAMEORIGIN` to prevent framing inside unauthorized iframes.",
    },
    "X-Content-Type-Options": {
        "title": "Missing X-Content-Type-Options Header",
        "severity": "low",
        "cvss": 3.7,
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-16",
        "remediation": "Add `X-Content-Type-Options: nosniff` to prevent browsers from MIME-sniffing the response content.",
    },
}


class WebCrawler:
    def __init__(self, timeout: float = 3.0, max_pages: int = 6):
        self.timeout = timeout
        self.max_pages = max_pages
        self.headers = {
            "User-Agent": "ADAPT-Security-Scanner/1.0 (Automated Vulnerability Assessment; +https://adapt.io)",
            "Accept": "text/html,application/xhtml+xml,application/json,*/*",
        }

    async def crawl_and_audit(self, target_url: str) -> Dict[str, Any]:
        """
        Crawls target website concurrently, maps discovered endpoints, and runs automated
        security configuration auditing in under 3 seconds.
        """
        # Ensure valid URL schema
        if not target_url.startswith(("http://", "https://")):
            target_url = "https://" + target_url

        parsed_base = urlparse(target_url)
        base_origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
        base_domain = parsed_base.netloc.lower()

        discovered_endpoints: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []
        observed_headers: Dict[str, str] = {}
        server_info: Dict[str, Any] = {
            "url": target_url,
            "domain": base_domain,
            "is_https": parsed_base.scheme == "https",
            "server_header": None,
            "powered_by": None,
            "openapi_detected": False,
        }

        async with httpx.AsyncClient(
            headers=self.headers,
            timeout=self.timeout,
            follow_redirects=True,
            verify=False,
        ) as client:
            # ── 1. Fetch Main Landing Page & Check Headers ───────────────────────
            links_to_crawl: List[str] = []
            try:
                main_resp = await client.get(target_url)
                observed_headers = {k.title(): v for k, v in main_resp.headers.items()}
                server_info["status_code"] = main_resp.status_code
                server_info["server_header"] = main_resp.headers.get("server")
                server_info["powered_by"] = main_resp.headers.get("x-powered-by")

                discovered_endpoints.append({
                    "path": parsed_base.path or "/",
                    "full_url": str(main_resp.url),
                    "method": "GET",
                    "status": main_resp.status_code,
                    "content_type": main_resp.headers.get("content-type", "unknown"),
                    "auth_required": main_resp.status_code in [401, 403],
                })

                # Check Security Headers
                for header_name, meta in SECURITY_HEADERS.items():
                    if header_name not in observed_headers:
                        findings.append({
                            "title": meta["title"],
                            "severity": meta["severity"],
                            "cvss_score": meta["cvss"],
                            "owasp_category": meta["owasp"],
                            "cwe_id": meta["cwe"],
                            "affected_endpoint": "/",
                            "description": f"The response for `{target_url}` is missing the `{header_name}` HTTP header.",
                            "remediation": meta["remediation"],
                            "confidence_score": 1.0,
                            "reasoning_trace": [
                                f"Sent GET request to `{target_url}`",
                                f"Inspected response headers: `{header_name}` was not found",
                                f"Mapped to {meta['owasp']} & {meta['cwe']}",
                            ]
                        })

                # Information Disclosure via Server / X-Powered-By
                if server_info["server_header"] or server_info["powered_by"]:
                    tech = server_info["server_header"] or server_info["powered_by"]
                    findings.append({
                        "title": "Server Banner / Technology Information Disclosure",
                        "severity": "low",
                        "cvss_score": 3.1,
                        "owasp_category": "A05:2021-Security Misconfiguration",
                        "cwe_id": "CWE-200",
                        "affected_endpoint": "/",
                        "description": f"The server discloses technology details in response headers (`{tech}`). Attackers can use this to target known CVEs.",
                        "remediation": "Configure web server (Nginx/Apache/Cloudflare) to suppress `Server` and `X-Powered-By` headers (`server_tokens off;`).",
                        "confidence_score": 0.95,
                        "reasoning_trace": [
                            f"Detected banner header: `{tech}`",
                            "Information disclosure aids reconnaissance and automated exploit scanning"
                        ]
                    })

                # CORS Wildcard Check
                cors_origin = main_resp.headers.get("access-control-allow-origin")
                cors_credentials = main_resp.headers.get("access-control-allow-credentials")
                if cors_origin == "*" and cors_credentials == "true":
                    findings.append({
                        "title": "Insecure CORS Policy with Wildcard & Credentials",
                        "severity": "high",
                        "cvss_score": 7.5,
                        "owasp_category": "A01:2021-Broken Access Control",
                        "cwe_id": "CWE-942",
                        "affected_endpoint": "/",
                        "description": "Cross-Origin Resource Sharing (CORS) is configured with `*` and credentials enabled, allowing malicious websites to read sensitive user data.",
                        "remediation": "Explicitly whitelist trusted origins instead of using wildcard `*`.",
                        "confidence_score": 0.98,
                        "reasoning_trace": [
                            "Inspected `Access-Control-Allow-Origin: *`",
                            "Flagged insecure credential sharing across arbitrary origins"
                        ]
                    })

                # Extract Links from HTML
                if "text/html" in main_resp.headers.get("content-type", "").lower():
                    links_to_crawl = self._extract_links_and_forms(main_resp.text, base_origin, base_domain)[:self.max_pages]

            except Exception as e:
                logger.warning(f"Error requesting base URL {target_url}: {e}")

            # ── 2. Probe Common Sensitive & API Paths in Parallel ────────────────
            async def probe_path(probe: str):
                probe_url = urljoin(base_origin, probe)
                try:
                    p_resp = await client.get(probe_url)
                    if p_resp.status_code in [200, 201, 301, 302, 401, 403]:
                        discovered_endpoints.append({
                            "path": probe,
                            "full_url": probe_url,
                            "method": "GET",
                            "status": p_resp.status_code,
                            "content_type": p_resp.headers.get("content-type", "unknown"),
                            "auth_required": p_resp.status_code in [401, 403],
                        })

                    # Flag exposed sensitive files
                    if p_resp.status_code == 200:
                        if probe in ["/.env", "/.git/HEAD"]:
                            findings.append({
                                "title": f"Critical Sensitive File Exposure: {probe}",
                                "severity": "critical",
                                "cvss_score": 9.8,
                                "owasp_category": "A05:2021-Security Misconfiguration",
                                "cwe_id": "CWE-552",
                                "affected_endpoint": probe,
                                "description": f"Sensitive file `{probe}` is publicly readable over the internet. This can lead to full credentials/source leakage.",
                                "remediation": f"Block public access to `{probe}` in web server routing rules.",
                                "confidence_score": 1.0,
                                "reasoning_trace": [
                                    f"Probed `{probe_url}`",
                                    f"Received HTTP 200 ({len(p_resp.text)} bytes)"
                                ]
                            })
                        elif probe in ["/openapi.json", "/swagger.json"]:
                            server_info["openapi_detected"] = True

                except Exception:
                    pass

            # Run all probe tasks concurrently
            probe_tasks = [probe_path(p) for p in COMMON_PROBE_PATHS]
            await asyncio.gather(*probe_tasks, return_exceptions=True)

            # ── 3. Crawl Discovered Pages in Parallel ───────────────────────────
            async def fetch_page(url: str):
                try:
                    resp = await client.get(url)
                    parsed_curr = urlparse(url)
                    discovered_endpoints.append({
                        "path": parsed_curr.path or "/",
                        "full_url": url,
                        "method": "GET",
                        "status": resp.status_code,
                        "content_type": resp.headers.get("content-type", "unknown"),
                        "auth_required": resp.status_code in [401, 403],
                    })
                except Exception:
                    pass

            if links_to_crawl:
                crawl_tasks = [fetch_page(u) for u in links_to_crawl]
                await asyncio.gather(*crawl_tasks, return_exceptions=True)

        # Deduplicate endpoints by (path, method)
        unique_endpoints = []
        seen = set()
        for ep in discovered_endpoints:
            key = (ep["path"], ep["method"])
            if key not in seen:
                seen.add(key)
                unique_endpoints.append(ep)

        return {
            "target_url": target_url,
            "server_info": server_info,
            "total_endpoints_found": len(unique_endpoints),
            "endpoints": unique_endpoints,
            "automated_findings": findings,
            "headers_inspected": list(observed_headers.keys()),
        }

    def _extract_links_and_forms(self, html: str, base_origin: str, base_domain: str) -> List[str]:
        """Extracts internal links and form endpoints using regex."""
        extracted: Set[str] = set()

        # Extract <a href="...">
        href_matches = re.findall(r'''href=["']([^"']+)["']''', html, re.IGNORECASE)
        for href in href_matches:
            if href.startswith(("javascript:", "mailto:", "tel:", "#")):
                continue
            full_url = urljoin(base_origin, href)
            p = urlparse(full_url)
            # Stay within same domain
            if p.netloc.lower() == base_domain and p.scheme in ["http", "https"]:
                clean_url = f"{p.scheme}://{p.netloc}{p.path}"
                extracted.add(clean_url)

        # Extract <form action="...">
        form_matches = re.findall(r'''action=["']([^"']+)["']''', html, re.IGNORECASE)
        for action in form_matches:
            if action and not action.startswith(("#", "javascript:")):
                full_url = urljoin(base_origin, action)
                p = urlparse(full_url)
                if p.netloc.lower() == base_domain:
                    clean_url = f"{p.scheme}://{p.netloc}{p.path}"
                    extracted.add(clean_url)

        return list(extracted)
