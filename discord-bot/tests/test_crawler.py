"""Site map tool of the dashboard: stays on one host, reads robots/sitemap/links/forms/JS, refuses internal targets."""
from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aiohttp import web  # noqa: E402

from antiratbot.dashboard import crawler  # noqa: E402

PAGES = {
    "/": '<html><title>Panel</title><a href="/about">a</a><a href="https://other.example/x">x</a>'
         '<form method="post" action="/login"></form><script src="/app.js"></script>'
         '<script>fetch("/api/v2/stats")</script></html>',
    "/about": '<a href="/secret/">s</a><a href="/">home</a>',
    "/secret/": "should not be fetched",
    "/app.js": 'const u = "/api/upload?id=1"; const w = "https://localhost/gate.php"; x="/logo.png"',
    "/robots.txt": "User-agent: *\nDisallow: /secret/\nSitemap: /sitemap.xml",
    "/sitemap.xml": '<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    '<url><loc>http://localhost:PORT/blog</loc></url></urlset>',
    "/blog": "<p>blog</p>",
}


class CrawlerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.hits: list[str] = []

        async def handler(request: web.Request) -> web.Response:
            self.hits.append(request.path)
            body = PAGES.get(request.path)
            if body is None:
                return web.Response(status=404)
            ctype = ("text/html" if not request.path.endswith((".js", ".txt", ".xml")) else
                     "application/javascript" if request.path.endswith(".js") else
                     "text/plain" if request.path.endswith(".txt") else "application/xml")
            return web.Response(text=body.replace("PORT", str(self.port)), content_type=ctype)

        app = web.Application()
        app.router.add_route("GET", "/{tail:.*}", handler)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        await self.runner.cleanup()

    async def test_refuses_internal(self):
        for bad in ("http://127.0.0.1/", "http://localhost/", "ftp://example.com", "http://10.0.0.1/",
                    "https://example.com:8443/", "http://user:pw@example.com/"):
            with self.assertRaises(crawler.CrawlError, msg=bad):
                await crawler.check_target(bad)

    async def test_site_map(self):
        # the test server runs on localhost, which the real tool refuses - allow it here only
        with mock.patch.object(crawler, "_public", return_value=True), \
                mock.patch.object(crawler, "MAX_PAGES_LIMIT", 50), mock.patch.object(crawler, "DELAY", 0):
            async def allow(url):
                return "http", "localhost"
            with mock.patch.object(crawler, "check_target", allow):
                res = await crawler.site_map(f"http://localhost:{self.port}/", 20)
        pages = {p["url"].split(str(self.port))[1] for p in res["pages"]}
        eps = {e["url"].split(str(self.port))[-1]: e for e in res["endpoints"]}
        self.assertIn("/", pages)
        self.assertIn("/about", pages)
        self.assertIn("/blog", pages)                       # from the sitemap
        self.assertNotIn("/secret/", self.hits)             # robots.txt respected
        self.assertIn("/login", eps)
        self.assertEqual(eps["/login"]["methods"], ["POST"])
        self.assertIn("/api/v2/stats", eps)                 # inline script
        self.assertTrue(eps["/api/v2/stats"]["api"])
        self.assertIn("/api/upload?id=1", eps)              # script file
        self.assertNotIn("/logo.png", eps)                  # static files are skipped
        self.assertIn("other.example", res["external"])
        self.assertIn("Disallow: /secret/", res["robots"])


if __name__ == "__main__":
    unittest.main()
