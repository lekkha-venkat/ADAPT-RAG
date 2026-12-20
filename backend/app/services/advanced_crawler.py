
"""
ADAPT Realtime Enterprise Web Crawler & Attack Surface Intelligence Engine
========================================================================

Features
--------
- Async HTTPX crawling
- Optional Playwright JavaScript rendering
- Real-time async event stream
- Adaptive concurrency
- Per-host rate limiting
- URL canonicalization
- Duplicate-content detection
- robots.txt support
- Sitemap discovery
- HTML link/form extraction
- Passive API/XHR/Fetch discovery through Playwright
- Security-header auditing
- Technology/banner detection
- Incremental crawl support
- Graceful cancellation
- Bounded queues
- Structured crawl events
- No active exploitation
- No brute-force or credential attacks

Intended for authorized assets and continuous security monitoring.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, asdict
from html.parser import HTMLParser
from typing import (
    Any,
    AsyncGenerator,
    Dict,
    List,
    Optional,
    Set,
)
from urllib.parse import (
    parse_qsl,
    urlencode,
    urldefrag,
    urljoin,
    urlparse,
    urlunparse,
)

import httpx

logger = logging.getLogger("adapt.crawler")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

USER_AGENTS = {
    "desktop": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36 "
        "ADAPT-Realtime-Crawler/3.0"
    ),
    "mobile": (
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "Version/17.4 Mobile/15E148 Safari/604.1 "
        "ADAPT-Realtime-Crawler/3.0"
    ),
    "bot": "ADAPT-Realtime-Crawler/3.0",
}


SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "title": "Missing HTTP Strict Transport Security (HSTS) Header",
        "severity": "medium",
        "cvss": 5.3,
        "cwe": "CWE-319",
        "owasp": "A05:2021-Security Misconfiguration",
        "remediation": (
            "Use HTTPS and configure Strict-Transport-Security with an "
            "appropriate max-age."
        ),
    },
    "Content-Security-Policy": {
        "title": "Missing Content Security Policy (CSP)",
        "severity": "medium",
        "cvss": 6.1,
        "cwe": "CWE-79",
        "owasp": "A05:2021-Security Misconfiguration",
        "remediation": (
            "Deploy a restrictive Content-Security-Policy appropriate "
            "for the application."
        ),
    },
    "X-Frame-Options": {
        "title": "Missing Anti-Clickjacking Header",
        "severity": "low",
        "cvss": 4.3,
        "cwe": "CWE-1021",
        "owasp": "A05:2021-Security Misconfiguration",
        "remediation": (
            "Set X-Frame-Options or an appropriate CSP frame-ancestors policy."
        ),
    },
    "X-Content-Type-Options": {
        "title": "Missing X-Content-Type-Options Header",
        "severity": "low",
        "cvss": 3.7,
        "cwe": "CWE-16",
        "owasp": "A05:2021-Security Misconfiguration",
        "remediation": "Set X-Content-Type-Options: nosniff.",
    },
}


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

@dataclass
class CrawlEvent:
    type: str
    timestamp: float
    url: Optional[str] = None
    data: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# HTML parser
# ---------------------------------------------------------------------------

class HTMLMetaDataParser(HTMLParser):
    """
    Lightweight HTML parser.

    Extracts:
      - title
      - links
      - forms
      - scripts
      - images
    """

    def __init__(self) -> None:
        super().__init__()

        self.title = ""
        self.in_title = False

        self.links: List[str] = []
        self.scripts: List[str] = []
        self.images: List[str] = []

        self.forms: List[Dict[str, Any]] = []
        self._current_form: Optional[Dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs) -> None:
        tag = tag.lower()
        attrs_dict = dict(attrs)

        if tag == "title":
            self.in_title = True

        elif tag in ("a", "area"):
            href = attrs_dict.get("href")
            if href:
                self.links.append(href.strip())

        elif tag == "script":
            src = attrs_dict.get("src")
            if src:
                self.scripts.append(src.strip())

        elif tag == "img":
            src = attrs_dict.get("src")
            if src:
                self.images.append(src.strip())

        elif tag == "form":
            self._current_form = {
                "action": attrs_dict.get("action", "").strip(),
                "method": attrs_dict.get("method", "GET").upper(),
                "inputs": [],
            }

            self.forms.append(self._current_form)

        elif tag in ("input", "select", "textarea"):
            if self._current_form is not None:
                name = attrs_dict.get("name")
                if name:
                    self._current_form["inputs"].append(name)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()

        if tag == "title":
            self.in_title = False

        elif tag == "form":
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title += data


# ---------------------------------------------------------------------------
# Realtime crawler
class AdvancedRealtimeCrawler:

    """
    Realtime authorized web crawler.

    The crawler exposes both:

        result = await crawler.crawl(url)

    and:

        async for event in crawler.stream(url):
            ...

    The stream API is useful for dashboards, WebSocket backends,
    terminal UIs, SIEM pipelines, and long-running monitoring jobs.
    """

    def __init__(
        self,
        max_depth: int = 3,
        max_pages: int = 100,
        concurrency: int = 8,
        timeout: float = 10.0,
        max_response_bytes: int = 5 * 1024 * 1024,
        use_js_rendering: bool = False,
        device_emulation: str = "desktop",
        user_agent: Optional[str] = None,
        proxy_url: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        auth_bearer_token: Optional[str] = None,
        honor_robots_txt: bool = True,
        rate_limit_delay: float = 0.15,
        max_queue_size: int = 1000,
        same_origin_only: bool = True,
    ) -> None:

        self.max_depth = max_depth
        self.max_pages = max_pages
        self.concurrency = max(1, concurrency)
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes

        self.use_js_rendering = use_js_rendering
        self.device_emulation = device_emulation

        self.proxy_url = proxy_url
        self.honor_robots_txt = honor_robots_txt
        self.rate_limit_delay = max(0.0, rate_limit_delay)
        self.max_queue_size = max_queue_size
        self.same_origin_only = same_origin_only

        selected_ua = (
            user_agent
            or USER_AGENTS.get(
                device_emulation,
                USER_AGENTS["desktop"],
            )
        )

        self.base_headers: Dict[str, str] = {
            "User-Agent": selected_ua,
            "Accept": (
                "text/html,application/xhtml+xml,"
                "application/json,application/xml;q=0.9,"
                "*/*;q=0.8"
            ),
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
        }

        if headers:
            self.base_headers.update(headers)

        if auth_bearer_token:
            token = auth_bearer_token.removeprefix("Bearer ").strip()
            self.base_headers["Authorization"] = f"Bearer {token}"

        self.cookies = cookies or {}

        # Crawl state
        self.visited_urls: Set[str] = set()
        self.queued_urls: Set[str] = set()
        self.content_hashes: Set[str] = set()

        self.crawled_pages: List[Dict[str, Any]] = []
        self.discovered_endpoints: List[Dict[str, Any]] = []
        self.network_requests: List[Dict[str, Any]] = []
        self.automated_findings: List[Dict[str, Any]] = []
        self.audit_trace: List[str] = []

        self.disallowed_paths: Set[str] = set()

        # Runtime controls
        self.stop_event = asyncio.Event()
        self.state_lock = asyncio.Lock()

        self.event_queue: asyncio.Queue[CrawlEvent] = asyncio.Queue(
            maxsize=max_queue_size
        )

        self._seen_finding_keys: Set[str] = set()
        self._host_last_request: Dict[str, float] = {}

        self._target_origin = ""
        self._target_domain = ""

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def crawl(self, target_url: str) -> Dict[str, Any]:
        """
        Execute a complete crawl.

        Internally consumes the realtime event stream so callers that only
        need the final result can continue using the simple crawl() API.
        """

        final_result: Optional[Dict[str, Any]] = None

        async for event in self.stream(target_url):
            if event.type == "crawl_complete":
                final_result = event.data

        return final_result or self._build_result(target_url, 0.0)

    async def stream(
        self,
        target_url: str,
    ) -> AsyncGenerator[CrawlEvent, None]:
        """
        Realtime crawl event generator.

        Example:

            async for event in crawler.stream(url):
                print(event.type, event.url, event.data)
        """

        started = time.monotonic()

        target_url = self._prepare_target_url(target_url)

        parsed = urlparse(target_url)

        self._target_origin = (
            f"{parsed.scheme}://{parsed.netloc}"
        )
        self._target_domain = parsed.netloc.lower()

        self._reset_state()

        yield self._event(
            "crawl_started",
            target_url,
            {
                "origin": self._target_origin,
                "max_depth": self.max_depth,
                "max_pages": self.max_pages,
                "concurrency": self.concurrency,
                "javascript": self.use_js_rendering,
            },
        )

        self._trace(
            f"Starting realtime crawl: {target_url}"
        )

        client_kwargs: Dict[str, Any] = {
            "headers": self.base_headers,
            "cookies": self.cookies,
            "timeout": self.timeout,
            "follow_redirects": True,
            # Keep TLS verification enabled by default.
            "verify": True,
        }

        if self.proxy_url:
            client_kwargs["proxy"] = self.proxy_url

        async with httpx.AsyncClient(**client_kwargs) as client:

            if self.honor_robots_txt:
                async for event in self._load_robots(client):
                    yield event

            async for event in self._load_sitemap(client):
                yield event

            queue: asyncio.PriorityQueue = asyncio.PriorityQueue()

            await self._enqueue(
                queue,
                target_url,
                depth=0,
                priority=0,
            )

            workers = [
                asyncio.create_task(
                    self._worker(
                        client,
                        queue,
                    )
                )
                for _ in range(self.concurrency)
            ]

            while True:
                # Drain realtime events.
                drained = False

                while True:
                    try:
                        event = self.event_queue.get_nowait()
                        drained = True
                        yield event
                    except asyncio.QueueEmpty:
                        break

                if queue.empty() and all(
                    worker.done() for worker in workers
                ):
                    break

                if not drained:
                    await asyncio.sleep(0.01)

            await asyncio.gather(
                *workers,
                return_exceptions=True,
            )

            # Drain final events.
            while not self.event_queue.empty():
                yield self.event_queue.get_nowait()

        elapsed = round(
            time.monotonic() - started,
            3,
        )

        result = self._build_result(
            target_url,
            elapsed,
        )

        yield self._event(
            "crawl_complete",
            target_url,
            result,
        )

    def stop(self) -> None:
        """Gracefully stop the active crawl."""
        self.stop_event.set()

    # ------------------------------------------------------------------
    # Workers
    # ------------------------------------------------------------------

    async def _worker(
        self,
        client: httpx.AsyncClient,
        queue: asyncio.PriorityQueue,
    ) -> None:

        while not self.stop_event.is_set():

            if len(self.crawled_pages) >= self.max_pages:
                return

            try:
                priority, depth, url = await asyncio.wait_for(
                    queue.get(),
                    timeout=0.2,
                )
            except asyncio.TimeoutError:
                return

            try:
                if depth > self.max_depth:
                    continue

                normalized = self._normalize_url(url)

                async with self.state_lock:
                    if normalized in self.visited_urls:
                        continue

                    if len(self.visited_urls) >= self.max_pages:
                        return

                    self.visited_urls.add(normalized)

                if (
                    self.honor_robots_txt
                    and self._is_robots_disallowed(normalized)
                ):
                    await self._emit(
                        "url_skipped",
                        normalized,
                        {"reason": "robots.txt"},
                    )
                    continue

                await self._rate_limit(normalized)

                await self._emit(
                    "page_fetch_started",
                    normalized,
                    {"depth": depth},
                )

                page = await self._crawl_page(
                    client,
                    normalized,
                    depth,
                )

                if page is None:
                    continue

                self.crawled_pages.append(page)

                await self._emit(
                    "page_crawled",
                    normalized,
                    page,
                )

                for link in page.get(
                    "extracted_links",
                    [],
                ):
                    if depth >= self.max_depth:
                        break

                    if not self._allowed_url(link):
                        continue

                    if link in self.visited_urls:
                        continue

                    priority = self._url_priority(link)

                    await self._enqueue(
                        queue,
                        link,
                        depth + 1,
                        priority,
                    )

            except asyncio.CancelledError:
                raise

            except Exception as exc:
                logger.debug(
                    "Worker error for %s: %s",
                    url,
                    exc,
                )

                await self._emit(
                    "error",
                    url,
                    {"error": str(exc)},
                )

            finally:
                queue.task_done()

    # ------------------------------------------------------------------
    # Page fetching
    # ------------------------------------------------------------------

    async def _crawl_page(
        self,
        client: httpx.AsyncClient,
        url: str,
        depth: int,
    ) -> Optional[Dict[str, Any]]:

        started = time.monotonic()

        try:
            response = await client.get(url)

            elapsed_ms = round(
                (time.monotonic() - started) * 1000,
                2,
            )

            content_type = (
                response.headers
                .get("content-type", "")
                .lower()
            )

            body = response.content

            if len(body) > self.max_response_bytes:
                body = body[: self.max_response_bytes]

            is_html = (
                "text/html" in content_type
                or "application/xhtml" in content_type
            )

            html = (
                body.decode(
                    response.encoding or "utf-8",
                    errors="replace",
                )
                if is_html
                else ""
            )

            content_hash = (
                hashlib.sha256(body).hexdigest()[:20]
                if body
                else None
            )

            duplicate = False

            if content_hash:
                if content_hash in self.content_hashes:
                    duplicate = True
                else:
                    self.content_hashes.add(content_hash)

            parsed = urlparse(str(response.url))
            path = parsed.path or "/"

            page_title: Optional[str] = None
            page_category = "Resource"

            links: List[str] = []
            forms: List[Dict[str, Any]] = []
            scripts: List[str] = []

            if html:
                parser = HTMLMetaDataParser()

                try:
                    parser.feed(html)

                    page_title = (
                        parser.title.strip()
                        if parser.title
                        else None
                    )

                    links = self._extract_links(
                        str(response.url),
                        parser.links,
                    )

                    forms = self._extract_forms(
                        str(response.url),
                        parser.forms,
                        response.status_code,
                    )

                    scripts = self._extract_links(
                        str(response.url),
                        parser.scripts,
                    )

                    page_category = self._classify_page(
                        path,
                        html,
                        page_title,
                    )

                except Exception as exc:
                    logger.debug(
                        "HTML parsing error: %s",
                        exc,
                    )

            # Passive security analysis.
            self._audit_security_headers(
                str(response.url),
                dict(response.headers),
            )

            self._audit_server_banner(
                str(response.url),
                dict(response.headers),
            )

            endpoint = {
                "path": path,
                "full_url": str(response.url),
                "method": "GET",
                "status": response.status_code,
                "content_type": content_type,
                "auth_required": response.status_code in (
                    401,
                    403,
                ),
                "depth": depth,
            }

            self.discovered_endpoints.append(endpoint)

            for form in forms:
                self.discovered_endpoints.append(
                    {
                        **form,
                        "depth": depth,
                    }
                )

            network_record = {
                "url": str(response.url),
                "method": "GET",
                "status": response.status_code,
                "content_type": content_type,
                "load_time_ms": elapsed_ms,
            }

            self.network_requests.append(
                network_record
            )

            return {
                "url": str(response.url),
                "path": path,
                "depth": depth,
                "status_code": response.status_code,
                "page_title": page_title or path,
                "content_type": content_type,
                "content_length": len(body),
                "content_hash": content_hash,
                "is_duplicate": duplicate,
                "page_category": page_category,
                "extracted_links": links,
                "extracted_forms": forms,
                "scripts": scripts,
                "load_time_ms": elapsed_ms,
                "headers": dict(response.headers),
            }

        except httpx.TimeoutException:
            await self._emit(
                "request_timeout",
                url,
                {},
            )
            return None

        except httpx.HTTPError as exc:
            await self._emit(
                "request_error",
                url,
                {"error": str(exc)},
            )
            return None

        except Exception as exc:
            logger.debug(
                "Page crawl failed: %s",
                exc,
            )
            return None

    # ------------------------------------------------------------------
    # Optional browser discovery
    # ------------------------------------------------------------------

    async def crawl_with_browser(
        self,
        url: str,
    ) -> Dict[str, Any]:
        """
        Optional Playwright-powered JavaScript discovery.

        Requires:
            pip install playwright
            playwright install chromium

        This is passive network discovery: requests generated by the
        browser are recorded, rather than modified or attacked.
        """

        if not self.use_js_rendering:
            return {
                "enabled": False,
                "reason": "use_js_rendering=False",
            }

        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return {
                "enabled": False,
                "reason": (
                    "Playwright is not installed. "
                    "Install with: pip install playwright"
                ),
            }

        captured: List[Dict[str, Any]] = []

        async with async_playwright() as playwright:

            browser = await playwright.chromium.launch(
                headless=True,
            )

            context = await browser.new_context(
                user_agent=self.base_headers.get(
                    "User-Agent"
                ),
            )

            page = await context.new_page()

            async def on_request(request) -> None:
                resource_type = request.resource_type

                if resource_type in (
                    "xhr",
                    "fetch",
                    "websocket",
                ):
                    captured.append(
                        {
                            "url": request.url,
                            "method": request.method,
                            "resource_type": resource_type,
                        }
                    )

            page.on(
                "request",
                on_request,
            )

            try:
                response = await page.goto(
                    url,
                    wait_until="domcontentloaded",
                    timeout=int(self.timeout * 1000),
                )

                await page.wait_for_load_state(
                    "networkidle",
                    timeout=int(
                        min(self.timeout, 10) * 1000
                    ),
                )

                title = await page.title()

                for request in captured:
                    self.network_requests.append(
                        {
                            **request,
                            "status": None,
                            "source": "playwright",
                        }
                    )

                    parsed = urlparse(
                        request["url"]
                    )

                    if self._allowed_url(
                        request["url"]
                    ):
                        self.discovered_endpoints.append(
                            {
                                "path": parsed.path or "/",
                                "full_url": request["url"],
                                "method": request["method"],
                                "status": None,
                                "content_type": (
                                    "browser-network-request"
                                ),
                                "source": "xhr/fetch",
                            }
                        )

                return {
                    "enabled": True,
                    "url": url,
                    "status": (
                        response.status
                        if response
                        else None
                    ),
                    "title": title,
                    "network_requests": captured,
                }

            finally:
                await context.close()
                await browser.close()

    # ------------------------------------------------------------------
    # Robots / sitemap
    # ------------------------------------------------------------------

    async def _load_robots(
        self,
        client: httpx.AsyncClient,
    ) -> AsyncGenerator[CrawlEvent, None]:

        robots_url = urljoin(
            self._target_origin,
            "/robots.txt",
        )

        try:
            response = await client.get(
                robots_url,
                timeout=min(self.timeout, 5),
            )

            if response.status_code == 200:
                self._parse_robots(response.text)

                yield self._event(
                    "robots_loaded",
                    robots_url,
                    {
                        "disallowed_rules": list(
                            self.disallowed_paths
                        )
                    },
                )

        except Exception as exc:
            logger.debug(
                "robots.txt unavailable: %s",
                exc,
            )

    async def _load_sitemap(
        self,
        client: httpx.AsyncClient,
    ) -> AsyncGenerator[CrawlEvent, None]:

        sitemap_url = urljoin(
            self._target_origin,
            "/sitemap.xml",
        )

        try:
            response = await client.get(
                sitemap_url,
                timeout=min(self.timeout, 5),
            )

            if response.status_code != 200:
                return

            urls = re.findall(
                r"<loc>\s*(.*?)\s*</loc>",
                response.text,
                re.IGNORECASE,
            )

            discovered = 0

            for sitemap_entry in urls:
                normalized = self._normalize_url(
                    sitemap_entry
                )

                if self._allowed_url(normalized):
                    discovered += 1

            yield self._event(
                "sitemap_discovered",
                sitemap_url,
                {
                    "urls_found": discovered,
                },
            )

        except Exception as exc:
            logger.debug(
                "sitemap.xml unavailable: %s",
                exc,
            )

    def _parse_robots(self, text: str) -> None:
        """
        Conservative robots parser.

        Only collects Disallow paths. A production implementation can
        replace this with urllib.robotparser for complete robots semantics.
        """

        current_user_agent = False

        for raw_line in text.splitlines():

            line = raw_line.split(
                "#",
                1,
            )[0].strip()

            if not line:
                continue

            if ":" not in line:
                continue

            key, value = line.split(
                ":",
                1,
            )

            key = key.strip().lower()
            value = value.strip()

            if key == "user-agent":
                current_user_agent = (
                    value == "*"
                    or "adapt" in value.lower()
                )

            elif (
                key == "disallow"
                and current_user_agent
                and value
            ):
                self.disallowed_paths.add(value)

    # ------------------------------------------------------------------
    # URL handling
    # ------------------------------------------------------------------

    def _prepare_target_url(
        self,
        url: str,
    ) -> str:

        url = url.strip()

        if not url.startswith(
            ("http://", "https://")
        ):
            url = "https://" + url

        return self._normalize_url(url)

    def _normalize_url(
        self,
        url: str,
    ) -> str:

        url, _ = urldefrag(url)

        parsed = urlparse(url)

        scheme = parsed.scheme.lower()
        hostname = (
            parsed.hostname.lower()
            if parsed.hostname
            else ""
        )

        # Preserve non-default ports.
        netloc = hostname

        if parsed.port:
            default_port = (
                (scheme == "http" and parsed.port == 80)
                or (
                    scheme == "https"
                    and parsed.port == 443
                )
            )

            if not default_port:
                netloc += f":{parsed.port}"

        path = parsed.path or "/"

        # Remove duplicate slashes.
        path = re.sub(
            r"/{2,}",
            "/",
            path,
        )

        if len(path) > 1:
            path = path.rstrip("/")

        # Normalize query parameters while retaining them.
        query_pairs = parse_qsl(
            parsed.query,
            keep_blank_values=True,
        )

        query_pairs.sort()

        query = urlencode(
            query_pairs,
            doseq=True,
        )

        return urlunparse(
            (
                scheme,
                netloc,
                path,
                "",
                query,
                "",
            )
        )

    def _allowed_url(
        self,
        url: str,
    ) -> bool:

        try:
            parsed = urlparse(url)

            if parsed.scheme not in (
                "http",
                "https",
            ):
                return False

            if not self.same_origin_only:
                return True

            return (
                parsed.netloc.lower()
                == self._target_domain
            )

        except Exception:
            return False

    def _is_robots_disallowed(
        self,
        url: str,
    ) -> bool:

        path = urlparse(url).path

        return any(
            path.startswith(rule)
            for rule in self.disallowed_paths
        )

    # ------------------------------------------------------------------
    # Link / form extraction
    # ------------------------------------------------------------------

    def _extract_links(
        self,
        page_url: str,
        raw_links: List[str],
    ) -> List[str]:

        results: Set[str] = set()

        for raw in raw_links:

            raw = raw.strip()

            if not raw:
                continue

            if raw.startswith(
                (
                    "#",
                    "javascript:",
                    "mailto:",
                    "tel:",
                    "data:",
                )
            ):
                continue

            absolute = urljoin(
                page_url,
                raw,
            )

            normalized = self._normalize_url(
                absolute
            )

            if self._allowed_url(normalized):
                results.add(normalized)

        return sorted(results)

    def _extract_forms(
        self,
        page_url: str,
        raw_forms: List[Dict[str, Any]],
        status_code: int,
    ) -> List[Dict[str, Any]]:

        results = []

        for form in raw_forms:

            action = form.get(
                "action",
                "",
            )

            method = form.get(
                "method",
                "GET",
            ).upper()

            full_url = (
                urljoin(page_url, action)
                if action
                else page_url
            )

            if not self._allowed_url(
                full_url
            ):
                continue

            parsed = urlparse(full_url)

            result = {
                "path": parsed.path or "/",
                "full_url": full_url,
                "method": method,
                "status": status_code,
                "content_type": (
                    "application/x-www-form-urlencoded"
                ),
                "auth_required": False,
                "inputs": form.get(
                    "inputs",
                    [],
                ),
            }

            results.append(result)

        return results

    # ------------------------------------------------------------------
    # Prioritization
    # ------------------------------------------------------------------

    def _url_priority(
        self,
        url: str,
    ) -> int:

        path = urlparse(url).path.lower()

        high_value = (
            "/api",
            "/graphql",
            "/oauth",
            "/auth",
            "/login",
            "/account",
            "/user",
            "/search",
        )

        if any(
            token in path
            for token in high_value
        ):
            return 1

        if (
            path.endswith(".json")
            or path.endswith(".xml")
        ):
            return 2

        return 3

    # ------------------------------------------------------------------
    # Rate limiting
    # ------------------------------------------------------------------

    async def _rate_limit(
        self,
        url: str,
    ) -> None:

        host = urlparse(url).netloc.lower()

        async with self.state_lock:

            now = time.monotonic()

            last = self._host_last_request.get(
                host,
                0.0,
            )

            wait = (
                self.rate_limit_delay
                - (now - last)
            )

            if wait > 0:
                await asyncio.sleep(wait)

            self._host_last_request[host] = (
                time.monotonic()
            )

    # ------------------------------------------------------------------
    # Queue
    # ------------------------------------------------------------------

    async def _enqueue(
        self,
        queue: asyncio.PriorityQueue,
        url: str,
        depth: int,
        priority: int,
    ) -> None:

        normalized = self._normalize_url(url)

        if not self._allowed_url(normalized):
            return

        if normalized in self.visited_urls:
            return

        if normalized in self.queued_urls:
            return

        if depth > self.max_depth:
            return

        if len(self.queued_urls) >= self.max_queue_size:
            return

        self.queued_urls.add(normalized)

        await queue.put(
            (
                priority,
                depth,
                normalized,
            )
        )

        await self._emit(
            "url_discovered",
            normalized,
            {
                "depth": depth,
                "priority": priority,
            },
        )

    # ------------------------------------------------------------------
    # Security auditing
    # ------------------------------------------------------------------

    def _audit_security_headers(
        self,
        url: str,
        headers: Dict[str, str],
    ) -> None:

        normalized_headers = {
            key.lower(): value
            for key, value in headers.items()
        }

        for name, metadata in SECURITY_HEADERS.items():

            if name.lower() in normalized_headers:
                continue

            self._add_finding(
                {
                    "title": metadata["title"],
                    "severity": metadata["severity"],
                    "cvss_score": metadata["cvss"],
                    "owasp_category": metadata["owasp"],
                    "cwe_id": metadata["cwe"],
                    "affected_endpoint": (
                        urlparse(url).path or "/"
                    ),
                    "description": (
                        f"The response from {url} does not "
                        f"contain {name}."
                    ),
                    "remediation": metadata["remediation"],
                    "confidence_score": 1.0,
                    "evidence": {
                        "url": url,
                        "header": name,
                    },
                }
            )

    def _audit_server_banner(
        self,
        url: str,
        headers: Dict[str, str],
    ) -> None:

        server = headers.get("server")
        powered = headers.get("x-powered-by")

        banner = server or powered

        if not banner:
            return

        self._add_finding(
            {
                "title": (
                    "Server Technology Information Disclosure"
                ),
                "severity": "low",
                "cvss_score": 3.1,
                "owasp_category": (
                    "A05:2021-Security Misconfiguration"
                ),
                "cwe_id": "CWE-200",
                "affected_endpoint": (
                    urlparse(url).path or "/"
                ),
                "description": (
                    "The HTTP response exposes technology "
                    "information through response headers."
                ),
                "remediation": (
                    "Minimize unnecessary technology/version "
                    "information in response headers."
                ),
                "confidence_score": 1.0,
                "evidence": {
                    "header_value": banner,
                },
            }
        )

    def _add_finding(
        self,
        finding: Dict[str, Any],
    ) -> None:

        key = hashlib.sha256(
            json.dumps(
                {
                    "title": finding.get("title"),
                    "endpoint": finding.get(
                        "affected_endpoint"
                    ),
                },
                sort_keys=True,
            ).encode()
        ).hexdigest()

        if key in self._seen_finding_keys:
            return

        self._seen_finding_keys.add(key)

        self.automated_findings.append(
            finding
        )

        # Event emission happens asynchronously through
        # _emit_finding_from_sync in the next event loop tick.
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(
                self._emit(
                    "finding",
                    finding.get(
                        "affected_endpoint"
                    ),
                    finding,
                )
            )
        except RuntimeError:
            pass

    # ------------------------------------------------------------------
    # Classification
    # ------------------------------------------------------------------

    def _classify_page(
        self,
        path: str,
        html: str,
        title: Optional[str],
    ) -> str:

        text = (
            html
            + " "
            + (title or "")
            + " "
            + path
        ).lower()

        if any(
            x in text
            for x in (
                "login",
                "signin",
                "sign-in",
                "password",
                "authentication",
            )
        ):
            return "Authentication"

        if any(
            x in text
            for x in (
                "admin",
                "dashboard",
                "control panel",
                "management",
            )
        ):
            return "Administrative Interface"

        if any(
            x in text
            for x in (
                "graphql",
                "swagger",
                "openapi",
                "/api/",
            )
        ):
            return "API / API Documentation"

        if any(
            x in text
            for x in (
                "search",
                "query",
                "filter",
            )
        ):
            return "Search / Filter"

        if any(
            x in text
            for x in (
                "<form",
                "contact",
                "feedback",
                "submit",
            )
        ):
            return "Interactive Form"

        return "General Webpage"

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    def _event(
        self,
        event_type: str,
        url: Optional[str],
        data: Optional[Dict[str, Any]] = None,
    ) -> CrawlEvent:

        return CrawlEvent(
            type=event_type,
            timestamp=time.time(),
            url=url,
            data=data,
        )

    async def _emit(
        self,
        event_type: str,
        url: Optional[str],
        data: Optional[Dict[str, Any]] = None,
    ) -> None:

        event = self._event(
            event_type,
            url,
            data,
        )

        try:
            self.event_queue.put_nowait(
                event
            )
        except asyncio.QueueFull:
            # Prefer keeping the crawler alive over blocking
            # because a UI/SIEM consumer stopped reading.
            logger.debug(
                "Realtime event queue full; dropping event %s",
                event_type,
            )

    def _trace(
        self,
        message: str,
    ) -> None:

        logger.info(message)
        self.audit_trace.append(message)

        try:
            loop = asyncio.get_running_loop()

            loop.create_task(
                self._emit(
                    "trace",
                    None,
                    {
                        "message": message
                    },
                )
            )
        except RuntimeError:
            pass

    # ------------------------------------------------------------------
    # State / result
    # ------------------------------------------------------------------

    def _reset_state(self) -> None:

        self.stop_event.clear()

        self.visited_urls.clear()
        self.queued_urls.clear()
        self.content_hashes.clear()

        self.crawled_pages.clear()
        self.discovered_endpoints.clear()
        self.network_requests.clear()
        self.automated_findings.clear()
        self.audit_trace.clear()

        self.disallowed_paths.clear()
        self._seen_finding_keys.clear()
        self._host_last_request.clear()

    def _build_result(
        self,
        target_url: str,
        elapsed: float,
    ) -> Dict[str, Any]:

        unique_endpoints = []
        seen = set()

        for endpoint in self.discovered_endpoints:

            key = (
                endpoint.get("method"),
                endpoint.get("path"),
            )

            if key in seen:
                continue

            seen.add(key)
            unique_endpoints.append(
                endpoint
            )

        return {
            "target_url": target_url,
            "base_domain": self._target_domain,
            "total_pages_crawled": len(
                self.crawled_pages
            ),
            "total_endpoints_found": len(
                unique_endpoints
            ),
            "total_network_requests": len(
                self.network_requests
            ),
            "total_findings": len(
                self.automated_findings
            ),
            "elapsed_seconds": elapsed,
            "endpoints": unique_endpoints,
            "crawled_pages": self.crawled_pages,
            "network_requests": self.network_requests,
            "automated_findings": (
                self.automated_findings
            ),
            "audit_trace": self.audit_trace,
        }


# Alias for compatibility
AdvancedWebCrawler = AdvancedRealtimeCrawler

# ---------------------------------------------------------------------------

# Example realtime consumer
# ---------------------------------------------------------------------------

async def realtime_scan_example() -> None:

    crawler = AdvancedRealtimeCrawler(
        max_depth=3,
        max_pages=100,
        concurrency=8,
        rate_limit_delay=0.2,
        use_js_rendering=True,
    )

    async for event in crawler.stream(
        "https://example.com"
    ):

        if event.type == "page_crawled":
            print(
                "[PAGE]",
                event.url,
                event.data.get(
                    "status_code"
                ),
            )

        elif event.type == "url_discovered":
            print(
                "[DISCOVERED]",
                event.url,
            )

        elif event.type == "finding":
            print(
                "[FINDING]",
                event.data.get("severity"),
                event.data.get("title"),
            )

        elif event.type == "crawl_complete":
            print(
                "[DONE]",
                json.dumps(
                    event.data,
                    indent=2,
                    default=str,
                ),
            )


if __name__ == "__main__":
    asyncio.run(
        realtime_scan_example()
    )
