"""Polite site map for the dashboard: which pages and endpoints a website exposes publicly.

It reads what the site itself publishes - robots.txt, sitemaps, the links, forms and scripts on its pages - and
pulls endpoint paths out of the JavaScript it serves. It does NOT guess URLs (no word lists, no brute force),
stays on the one host, follows robots.txt, waits between requests and stops after a page limit.

Safety: only http/https on ports 80/443, every address is resolved first and private, loopback, link-local and
other internal addresses are refused (also after redirects), responses are size-capped.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urldefrag, urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import aiohttp
import aiohttp.abc

USER_AGENT = "AntiRat-SiteMap/1.0 (+https://github.com/DebugSticq/AntiRat; polite crawler, follows robots.txt)"
MAX_BODY = 2 * 1024 * 1024
DELAY = 0.5
TOTAL_SECONDS = 120
MAX_PAGES_LIMIT = 200

# quoted paths and URLs inside JavaScript: "/api/v1/users", '/auth/login', `https://host/x`
JS_PATH = re.compile(r"""["'`](/(?:[A-Za-z0-9_\-.~%]+/)*[A-Za-z0-9_\-.~%{}:]*(?:\?[^"'`\s<>]{0,200})?)["'`]""")
JS_URL = re.compile(r"""["'`](https?://[^"'`\s<>]{3,300})["'`]""")
API_HINT = re.compile(r"(^|/)(api|v\d+|graphql|rest|ajax|auth|login|oauth|upload|webhook|admin|panel|gate|bot)(/|$|\?)", re.I)
STATIC = re.compile(r"\.(png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|mp4|mp3|webm|map)(\?|$)", re.I)


class CrawlError(Exception):
    pass


def _public(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
                or a.is_unspecified or (a.version == 6 and a.ipv4_mapped and not _public(str(a.ipv4_mapped))))


async def check_target(url: str) -> tuple[str, str]:
    """(scheme, host) if the URL may be fetched, else CrawlError."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise CrawlError("only http:// and https:// addresses")
    if parts.port not in (None, 80, 443):
        raise CrawlError("only the normal web ports (80 / 443)")
    if parts.username or parts.password:
        raise CrawlError("no user names or passwords in the address")
    host = parts.hostname.lower()
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80),
                                                             type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise CrawlError(f"{host} does not resolve") from None
    ips = {i[4][0] for i in infos}
    if not ips or not all(_public(ip) for ip in ips):
        raise CrawlError("that address points to an internal network - not allowed")
    return parts.scheme, host


class SafeResolver(aiohttp.abc.AbstractResolver):
    """Resolves like normal but drops internal addresses, so a DNS answer that changes between the check and the
    connection (DNS rebinding) still cannot reach the internal network."""

    def __init__(self) -> None:
        self._inner = aiohttp.ThreadedResolver()

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET):
        infos = await self._inner.resolve(host, port, family)
        safe = [i for i in infos if _public(i["host"])]
        if not safe:
            raise OSError(f"{host} resolves to an internal address")
        return safe

    async def close(self) -> None:
        await self._inner.close()


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[tuple[str, str]] = []
        self.scripts: list[str] = []
        self.inline_js: list[str] = []
        self._in_script = False
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag in ("a", "area") and a.get("href"):
            self.links.append(a["href"])
        elif tag == "link" and a.get("href") and a.get("rel", "") not in ("stylesheet", "icon", "preload"):
            self.links.append(a["href"])
        elif tag == "iframe" and a.get("src"):
            self.links.append(a["src"])
        elif tag == "form":
            self.forms.append(((a.get("method") or "GET").upper(), a.get("action") or ""))
        elif tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
            else:
                self._in_script = True
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_script and len(self.inline_js) < 20:
            self.inline_js.append(data[:200_000])
        if self._in_title and len(self.title) < 200:
            self.title += data.strip()


def _norm(url: str) -> str:
    url, _ = urldefrag(url)
    return url


def _same_site(url: str, host: str) -> bool:
    h = (urlsplit(url).hostname or "").lower()
    return h == host or h == "www." + host or "www." + h == host


async def site_map(start: str, max_pages: int = 60, progress=None) -> dict[str, Any]:
    """Crawls one site and returns pages, endpoints found in forms/JavaScript, sitemap and robots entries."""
    start = start.strip()
    if not re.match(r"^https?://", start, re.I):
        start = "https://" + start
    scheme, host = await check_target(start)
    max_pages = max(1, min(MAX_PAGES_LIMIT, int(max_pages)))
    base = f"{scheme}://{urlsplit(start).netloc}"
    began = time.monotonic()
    pages: dict[str, dict[str, Any]] = {}
    endpoints: dict[str, dict[str, Any]] = {}
    external: set[str] = set()
    sitemap_urls: list[str] = []
    robots_lines: list[str] = []
    notes: list[str] = []
    robots = RobotFileParser()
    robots.parse([])

    timeout = aiohttp.ClientTimeout(total=20, sock_connect=8)
    connector = aiohttp.TCPConnector(resolver=SafeResolver(), limit=2, ttl_dns_cache=0)
    async with aiohttp.ClientSession(headers={"User-Agent": USER_AGENT}, timeout=timeout, connector=connector) as session:
        async def fetch(url: str) -> tuple[int, str, str, str]:
            """(status, content type, text, final url) - redirects followed by hand, each target checked."""
            for _ in range(5):
                await check_target(url)
                async with session.get(url, allow_redirects=False) as r:
                    if r.status in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                        url = urljoin(url, r.headers["Location"])
                        continue
                    ctype = r.headers.get("Content-Type", "").split(";")[0].strip().lower()
                    data = await r.content.read(MAX_BODY)
                    text = data.decode(r.charset or "utf-8", "replace") if (
                        ctype.startswith("text/") or "javascript" in ctype or "json" in ctype or "xml" in ctype) else ""
                    return r.status, ctype, text, url
            raise CrawlError("too many redirects")

        def add_endpoint(url: str, how: str, method: str = "") -> None:
            url = _norm(url)
            if not url or STATIC.search(url):
                return
            if not _same_site(url, host):
                if url.startswith(("http://", "https://")):
                    external.add(urlsplit(url).hostname or url)
                return
            e = endpoints.setdefault(url, {"url": url, "found": set(), "methods": set(), "api": bool(API_HINT.search(urlsplit(url).path))})
            e["found"].add(how)
            if method:
                e["methods"].add(method)

        # robots.txt and sitemaps first
        try:
            st, _, text, _ = await fetch(base + "/robots.txt")
            if st == 200 and text:
                robots.parse(text.splitlines())
                for line in text.splitlines()[:400]:
                    line = line.split("#", 1)[0].strip()
                    low = line.lower()
                    if low.startswith(("disallow:", "allow:")) and line.split(":", 1)[1].strip():
                        robots_lines.append(line)
                        add_endpoint(urljoin(base, line.split(":", 1)[1].strip().replace("*", "")), "robots.txt")
                    elif low.startswith("sitemap:"):
                        sitemap_urls.append(urljoin(base, line.split(":", 1)[1].strip()))
        except (CrawlError, aiohttp.ClientError, asyncio.TimeoutError) as ex:
            notes.append(f"robots.txt: {ex}")
        if not sitemap_urls:
            sitemap_urls.append(base + "/sitemap.xml")

        queue: list[str] = [start]
        seen_sitemaps: set[str] = set()
        sitemap_entries: list[str] = []
        while sitemap_urls and len(seen_sitemaps) < 10:
            sm = sitemap_urls.pop(0)
            if sm in seen_sitemaps or not _same_site(sm, host):
                continue
            seen_sitemaps.add(sm)
            try:
                await asyncio.sleep(DELAY)
                st, _, text, _ = await fetch(sm)
                if st != 200 or not text:
                    continue
                root = ET.fromstring(text.encode("utf-8", "replace")[:MAX_BODY])
                for loc in root.iter():
                    if loc.tag.endswith("loc") and loc.text:
                        u = loc.text.strip()
                        if root.tag.endswith("sitemapindex"):
                            sitemap_urls.append(u)
                        elif len(sitemap_entries) < 2000:
                            sitemap_entries.append(u)
                            if _same_site(u, host):
                                queue.append(u)
            except (CrawlError, aiohttp.ClientError, asyncio.TimeoutError, ET.ParseError):
                continue

        scripts_done: set[str] = set()
        visited: set[str] = set()
        while queue and len(visited) < max_pages:
            if time.monotonic() - began > TOTAL_SECONDS:
                notes.append(f"stopped after {TOTAL_SECONDS} s")
                break
            url = _norm(queue.pop(0))
            if url in visited or not _same_site(url, host) or STATIC.search(url):
                continue
            visited.add(url)
            if not robots.can_fetch(USER_AGENT, url):
                pages[url] = {"url": url, "status": "skipped (robots.txt)"}
                continue
            await asyncio.sleep(DELAY)
            try:
                status, ctype, text, final = await fetch(url)
            except CrawlError as ex:
                pages[url] = {"url": url, "status": f"refused: {ex}"}
                continue
            except (aiohttp.ClientError, asyncio.TimeoutError) as ex:
                pages[url] = {"url": url, "status": f"error: {type(ex).__name__}"}
                continue
            page = pages[url] = {"url": url, "status": status, "type": ctype}
            if final != url:
                page["redirect"] = final
            if progress:
                progress(len(visited), max_pages)
            if "html" not in ctype or not text:
                continue
            parser = _Links()
            try:
                parser.feed(text)
            except Exception:
                continue
            page["title"] = parser.title[:120]
            for href in parser.links:
                full = _norm(urljoin(final, href.strip()))
                if full.startswith(("http://", "https://")):
                    if _same_site(full, host):
                        if full not in visited and len(queue) < 5000:
                            queue.append(full)
                    else:
                        external.add(urlsplit(full).hostname or full)
            for method, action in parser.forms:
                add_endpoint(urljoin(final, action) if action else final, "form", method)
            js_sources = list(parser.inline_js)
            for src in parser.scripts[:30]:
                js = _norm(urljoin(final, src))
                if not _same_site(js, host):
                    external.add(urlsplit(js).hostname or js)
                    continue
                if js in scripts_done or len(scripts_done) >= 40:
                    continue
                scripts_done.add(js)
                await asyncio.sleep(DELAY)
                try:
                    st, _, body, _ = await fetch(js)
                    if st == 200:
                        js_sources.append(body)
                except (CrawlError, aiohttp.ClientError, asyncio.TimeoutError):
                    pass
            for js in js_sources:
                for m in JS_PATH.finditer(js):
                    p = m.group(1)
                    if len(p) > 1 and not p.startswith("//") and " " not in p:
                        add_endpoint(urljoin(base, p), "javascript")
                for m in JS_URL.finditer(js):
                    add_endpoint(m.group(1), "javascript")

    for e in endpoints.values():
        e["found"], e["methods"] = sorted(e["found"]), sorted(e["methods"])
        e["visited"] = e["url"] in pages
    eps = sorted(endpoints.values(), key=lambda e: (not e["api"], e["url"]))
    return {"start": start, "host": host, "pages": sorted(pages.values(), key=lambda p: p["url"]),
            "endpoints": eps[:2000], "external": sorted(external)[:300], "sitemap": sitemap_entries[:2000],
            "robots": robots_lines[:300], "notes": notes, "seconds": round(time.monotonic() - began, 1),
            "limit": max_pages}
