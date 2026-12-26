"""Real HTML, Performance (LCP/CLS), SEO, Accessibility, and Security audit engine."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Any

MAX_HTML_BYTES = 2 * 1024 * 1024  # 2 MB cap
FETCH_TIMEOUT_SECONDS = 8

SAMPLE_SITES: dict[str, dict[str, Any]] = {
    "shopflow": {
        "label": "shopflow-store.example (E-Commerce Storefront)",
        "url": "https://shopflow-store.example",
        "ttfb_ms": 920,
        "headers": {
            "content-type": "text/html; charset=utf-8",
            "server": "nginx",
        },
        "html": """<!DOCTYPE html>
<html>
<head>
  <title>ShopFlow</title>
  <script src="https://cdn.example.com/analytics-bundle.js"></script>
  <script src="https://cdn.example.com/chat-widget.js"></script>
  <script src="https://cdn.example.com/pixel-tracker.js"></script>
  <link rel="stylesheet" href="https://cdn.example.com/huge-theme.css">
</head>
<body>
  <div class="nav">
    <a href="/"><img src="http://shopflow-store.example/logo.png"></a>
    <button class="icon-btn"></button>
  </div>
  <div class="hero">
    <img src="https://cdn.example.com/hero-4k-banner.jpg" loading="lazy">
    <h3>Summer Sale — Up to 50% Off Sneakers</h3>
    <p>Fast shipping on every order.</p>
    <form action="/subscribe">
      <input type="email" placeholder="Enter email">
      <button type="submit">Join</button>
    </form>
  </div>
  <div class="products">
    <img src="https://cdn.example.com/shoe-1.jpg">
    <img src="https://cdn.example.com/shoe-2.jpg">
    <a href="/buy" tabindex="3">Buy now</a>
  </div>
</body>
</html>""",
    },
    "apexsaas": {
        "label": "apexmetrics.example (B2B SaaS Landing)",
        "url": "https://apexmetrics.example",
        "ttfb_ms": 340,
        "headers": {
            "content-type": "text/html; charset=utf-8",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "x-content-type-options": "nosniff",
            "cache-control": "public, max-age=300",
        },
        "html": """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ApexMetrics — Real-Time Revenue Analytics for Growing SaaS Teams</title>
  <meta name="description" content="Track MRR, churn, cohort retention, and Stripe expansion revenue in one clean dashboard built for founders.">
  <meta property="og:title" content="ApexMetrics Revenue Analytics">
  <script src="https://cdn.example.com/heavy-chart-init.js"></script>
  <link rel="canonical" href="https://apexmetrics.example/">
</head>
<body>
  <header>
    <nav aria-label="Main"><a href="#pricing">Pricing</a></nav>
  </header>
  <main>
    <h1>Stop guessing your SaaS churn rate</h1>
    <img src="https://cdn.example.com/dashboard-hero.webp" alt="ApexMetrics dashboard preview">
    <h3>Why founders switch in 5 minutes</h3>
    <p>Connect Stripe in one click and get board-ready SaaS metrics automatically.</p>
    <form action="/signup">
      <label for="work-email">Work email</label>
      <input id="work-email" type="email" autocomplete="email" required>
      <button type="submit">Start Free Trial</button>
    </form>
  </main>
</body>
</html>""",
    },
    "brightdental": {
        "label": "brightdental-austin.example (Local Service Business)",
        "url": "http://brightdental-austin.example",
        "ttfb_ms": 1480,
        "headers": {
            "content-type": "text/html; charset=utf-8",
        },
        "html": """<!DOCTYPE html>
<html>
<head>
  <title>Home | Bright Dental Clinic Austin Texas Cosmetic Dentistry Implants Veneers Whitening</title>
  <script src="http://brightdental-austin.example/jquery.min.js"></script>
  <script src="http://brightdental-austin.example/slider.js"></script>
</head>
<body>
  <div id="top">
    <h1>Bright Dental</h1>
    <h1>Book Your Smile Today</h1>
    <img src="http://brightdental-austin.example/office.png">
    <form>
      <input type="text" placeholder="Your Name">
      <input type="tel" placeholder="Phone">
      <button></button>
    </form>
  </div>
</body>
</html>""",
    },
}


class _AuditHTMLParser(HTMLParser):
    """Collects DOM metadata needed for performance, SEO, a11y, and security checks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_head = False
        self.in_title = False
        self.in_script = False
        self.in_style = False
        self.current_heading: str | None = None
        self.current_button_or_link: dict[str, Any] | None = None

        self.html_lang: str | None = None
        self.title_chunks: list[str] = []
        self.meta_tags: list[dict[str, str]] = []
        self.links: list[dict[str, str]] = []
        self.scripts: list[dict[str, Any]] = []
        self.images: list[dict[str, str]] = []
        self.headings: list[tuple[int, str]] = []
        self.inputs: list[dict[str, str]] = []
        self.labels_for: set[str] = set()
        self.inside_label = False
        self.interactive_elements: list[dict[str, Any]] = []
        self.has_main = False
        self.has_nav = False
        self.has_ld_json = False
        self.positive_tabindex: list[str] = []
        self.inline_style_bytes = 0
        self.inline_script_bytes = 0
        self.http_asset_urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if t == "html":
            self.html_lang = attr_map.get("lang", "").strip()
        elif t == "head":
            self.in_head = True
        elif t == "title":
            self.in_title = True
        elif t == "meta":
            self.meta_tags.append(attr_map)
        elif t == "link":
            self.links.append(attr_map)
            href = attr_map.get("href", "")
            if href.startswith("http://"):
                self.http_asset_urls.append(href)
        elif t == "script":
            self.in_script = True
            script_type = attr_map.get("type", "").lower()
            if "ld+json" in script_type:
                self.has_ld_json = True
            src = attr_map.get("src", "")
            if src.startswith("http://"):
                self.http_asset_urls.append(src)
            self.scripts.append(
                {
                    "src": src,
                    "in_head": self.in_head,
                    "async": "async" in attr_map,
                    "defer": "defer" in attr_map,
                    "type": script_type,
                }
            )
        elif t == "style":
            self.in_style = True
        elif t == "img":
            self.images.append(attr_map)
            src = attr_map.get("src", "")
            if src.startswith("http://"):
                self.http_asset_urls.append(src)
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self.current_heading = t
            self.headings.append((int(t[1]), ""))
        elif t == "label":
            self.inside_label = True
            if attr_map.get("for"):
                self.labels_for.add(attr_map["for"])
        elif t in ("input", "select", "textarea"):
            if attr_map.get("type", "").lower() not in ("hidden", "submit", "button", "reset"):
                entry = dict(attr_map)
                entry["_tag"] = t
                entry["_wrapped_by_label"] = "1" if self.inside_label else ""
                self.inputs.append(entry)
        elif t in ("button", "a"):
            self.current_button_or_link = {
                "tag": t,
                "aria_label": attr_map.get("aria-label", "").strip(),
                "aria_labelledby": attr_map.get("aria-labelledby", "").strip(),
                "title": attr_map.get("title", "").strip(),
                "href": attr_map.get("href", ""),
                "text": "",
                "has_img_alt": False,
            }
        elif t == "main":
            self.has_main = True
        elif t == "nav":
            self.has_nav = True

        if "role" in attr_map and attr_map["role"].lower() == "main":
            self.has_main = True

        tabindex = attr_map.get("tabindex", "").strip()
        if tabindex.isdigit() and int(tabindex) > 0:
            self.positive_tabindex.append(f"<{t} tabindex=\"{tabindex}\">")

        if t == "img" and self.current_button_or_link is not None:
            if attr_map.get("alt", "").strip():
                self.current_button_or_link["has_img_alt"] = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "head":
            self.in_head = False
        elif t == "title":
            self.in_title = False
        elif t == "script":
            self.in_script = False
        elif t == "style":
            self.in_style = False
        elif t == self.current_heading:
            self.current_heading = None
        elif t == "label":
            self.inside_label = False
        elif t in ("button", "a") and self.current_button_or_link is not None:
            self.interactive_elements.append(self.current_button_or_link)
            self.current_button_or_link = None

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_chunks.append(data)
        if self.in_style:
            self.inline_style_bytes += len(data.encode("utf-8", errors="ignore"))
        if self.in_script:
            self.inline_script_bytes += len(data.encode("utf-8", errors="ignore"))
        if self.current_heading and self.headings:
            lvl, txt = self.headings[-1]
            self.headings[-1] = (lvl, (txt + data).strip())
        if self.current_button_or_link is not None:
            self.current_button_or_link["text"] += data


def _is_blocked_host(hostname: str) -> bool:
    """Block SSRF against loopback, link-local, or private network addresses."""
    if not hostname:
        return True
    lower = hostname.lower()
    if lower in ("localhost", "0.0.0.0") or lower.endswith(".local") or lower.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(lower)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        for info in infos:
            addr = info[4][0]
            ip = ipaddress.ip_address(addr)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return True
    except OSError:
        # DNS failure will be handled gracefully during fetch
        return False
    return False


def fetch_url_for_audit(raw_url: str) -> dict[str, Any]:
    """Fetch a live public URL and return html, headers, final_url, status, ttfb_ms."""
    url = raw_url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Please enter a valid http:// or https:// website URL.")
    if _is_blocked_host(parsed.hostname):
        raise ValueError("Private or local network URLs cannot be scanned. Use a public URL, sample site, or Paste HTML.")

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "SitePulseAuditBot/1.0 (+https://sitepulse.app)",
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        },
    )
    ctx = ssl.create_default_context()
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_SECONDS, context=ctx) as resp:
            ttfb_ms = int((time.perf_counter() - start) * 1000)
            body = resp.read(MAX_HTML_BYTES)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            charset = resp.headers.get_content_charset() or "utf-8"
            html = body.decode(charset, errors="replace")
            return {
                "html": html,
                "headers": headers,
                "final_url": resp.geturl(),
                "status_code": resp.status,
                "ttfb_ms": ttfb_ms,
                "byte_size": len(body),
            }
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Target server returned HTTP {exc.code} ({exc.reason}).") from exc
    except Exception as exc:
        raise RuntimeError(
            f"Could not reach {parsed.hostname} ({exc}). "
            "If running offline or behind a firewall, try a Sample Site or Paste HTML mode."
        ) from exc


def _score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 88:
        return "A"
    if score >= 80:
        return "B+"
    if score >= 70:
        return "B"
    if score >= 60:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def analyze_html(
    html: str,
    *,
    target_label: str,
    target_url: str = "",
    headers: dict[str, str] | None = None,
    ttfb_ms: int | None = None,
    source_type: str = "html",
) -> dict[str, Any]:
    """Run comprehensive Performance, SEO, Accessibility, and Security audit."""
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    parser = _AuditHTMLParser()
    parser.feed(html)
    parser.close()

    byte_size = len(html.encode("utf-8", errors="ignore"))
    issues: list[dict[str, Any]] = []
    penalties = {"performance": 0, "seo": 0, "accessibility": 0, "security": 0}

    def add_issue(
        *,
        category: str,
        severity: str,
        points: int,
        title: str,
        impact: str,
        recommendation: str,
        fix_snippet: str,
        cwv_metric: str = "",
    ) -> None:
        penalties[category] += points
        issues.append(
            {
                "id": f"{category[:3]}_{len(issues) + 1}",
                "category": category,
                "severity": severity,
                "points_deducted": points,
                "title": title,
                "impact": impact,
                "recommendation": recommendation,
                "fix_snippet": fix_snippet,
                "cwv_metric": cwv_metric,
            }
        )

    # ---------------- PERFORMANCE & CORE WEB VITALS ----------------
    if ttfb_ms is not None and ttfb_ms > 800:
        add_issue(
            category="performance",
            severity="critical",
            points=18,
            title=f"Slow Time to First Byte ({ttfb_ms} ms)",
            impact="High TTFB directly delays Largest Contentful Paint (LCP) and increases mobile bounce rates by up to 32%.",
            recommendation="Enable CDN edge caching, compress HTML with Brotli/Gzip, and optimize backend database queries so TTFB stays under 600 ms.",
            fix_snippet="Cache-Control: public, max-age=60, stale-while-revalidate=300",
            cwv_metric="TTFB / LCP",
        )
    elif ttfb_ms is not None and ttfb_ms > 500:
        add_issue(
            category="performance",
            severity="warning",
            points=8,
            title=f"Elevated Time to First Byte ({ttfb_ms} ms)",
            impact="Server latency eats into your 2.5s LCP budget before assets can even begin downloading.",
            recommendation="Add edge HTML caching or HTTP/2+ early hints to pull TTFB under 400 ms.",
            fix_snippet="Cache-Control: public, s-maxage=300, stale-while-revalidate=600",
            cwv_metric="TTFB",
        )

    blocking_scripts = [
        s
        for s in parser.scripts
        if s["in_head"] and s["src"] and not s["async"] and not s["defer"] and s["type"] != "module"
    ]
    if blocking_scripts:
        sample_src = blocking_scripts[0]["src"]
        add_issue(
            category="performance",
            severity="critical",
            points=min(24, 10 + 5 * len(blocking_scripts)),
            title=f"{len(blocking_scripts)} render-blocking script(s) in <head>",
            impact="Synchronous scripts pause HTML parsing and delay First Contentful Paint and LCP element render.",
            recommendation="Add defer (or type=\"module\") to non-critical scripts so HTML renders immediately.",
            fix_snippet=f'<script src="{sample_src}" defer></script>',
            cwv_metric="LCP / FCP",
        )

    above_fold_imgs = parser.images[:2]
    lazy_hero_img = next((img for img in above_fold_imgs if img.get("loading", "").lower() == "lazy"), None)
    if lazy_hero_img:
        src = lazy_hero_img.get("src", "/hero.webp")
        add_issue(
            category="performance",
            severity="critical",
            points=16,
            title="Above-the-fold / hero image is lazy-loaded (LCP anti-pattern)",
            impact="Putting loading=\"lazy\" on an above-the-fold hero image adds hundreds of milliseconds of LCP resource load delay.",
            recommendation="Remove loading=\"lazy\" from your primary above-the-fold image and set fetchpriority=\"high\".",
            fix_snippet=f'<img src="{src}" width="1200" height="630" fetchpriority="high" decoding="async" alt="Hero preview">',
            cwv_metric="LCP",
        )
    elif above_fold_imgs and not any(img.get("fetchpriority", "").lower() == "high" for img in above_fold_imgs):
        src = above_fold_imgs[-1].get("src", "/hero.webp")
        add_issue(
            category="performance",
            severity="info",
            points=5,
            title="Primary image missing fetchpriority=\"high\"",
            impact="Without a priority hint, browsers may queue hero images behind stylesheets or secondary assets.",
            recommendation="Add fetchpriority=\"high\" to your main above-the-fold image so the browser prioritizes it immediately.",
            fix_snippet=f'<img src="{src}" fetchpriority="high" width="1200" height="630" alt="Product hero">',
            cwv_metric="LCP",
        )

    imgs_missing_dims = [
        img for img in parser.images if not (img.get("width") and img.get("height"))
    ]
    if imgs_missing_dims:
        add_issue(
            category="performance",
            severity="warning",
            points=min(14, 6 + 2 * len(imgs_missing_dims)),
            title=f"{len(imgs_missing_dims)} image(s) missing explicit width & height",
            impact="Images without intrinsic dimensions cause Cumulative Layout Shift (CLS) jumps as they load, hurting conversions.",
            recommendation="Always specify width and height attributes (or CSS aspect-ratio) on every <img> element.",
            fix_snippet='<img src="product.webp" width="640" height="420" loading="lazy" alt="Product photo">',
            cwv_metric="CLS",
        )

    legacy_format_imgs = [
        img
        for img in parser.images
        if re.search(r"\.(png|jpe?g|bmp)(\?|$)", img.get("src", ""), re.IGNORECASE)
    ]
    if legacy_format_imgs:
        add_issue(
            category="performance",
            severity="warning",
            points=8,
            title=f"{len(legacy_format_imgs)} image(s) served in legacy JPG/PNG format",
            impact="Unoptimized PNG/JPEG assets are often 30–65% larger than WebP/AVIF, inflating LCP download duration.",
            recommendation="Convert hero and product imagery to AVIF/WebP using <picture> or an image CDN.",
            fix_snippet='<picture>\n  <source srcset="hero.avif" type="image/avif">\n  <source srcset="hero.webp" type="image/webp">\n  <img src="hero.jpg" width="1200" height="630" fetchpriority="high" alt="Hero">\n</picture>',
            cwv_metric="LCP",
        )

    if byte_size > 180_000:
        add_issue(
            category="performance",
            severity="warning",
            points=12,
            title=f"Large HTML document ({byte_size // 1024} KB)",
            impact="Bloated initial HTML slows network transfer, DOM construction, and hydration on mobile devices.",
            recommendation="Trim inline JSON/CSS bloat, paginate heavy lists, and enable Brotli compression.",
            fix_snippet="Content-Encoding: br",
            cwv_metric="FCP / INP",
        )

    has_viewport = any(m.get("name", "").lower() == "viewport" for m in parser.meta_tags)
    if not has_viewport:
        add_issue(
            category="performance",
            severity="critical",
            points=14,
            title="Missing responsive <meta name=\"viewport\"> tag",
            impact="Mobile browsers render a zoomed-out desktop layout and add tap delay, hurting mobile conversions and INP.",
            recommendation="Add a standard responsive viewport meta tag inside <head>.",
            fix_snippet='<meta name="viewport" content="width=device-width, initial-scale=1">',
            cwv_metric="INP / Mobile",
        )

    # ---------------- SEO & CONVERSION ----------------
    title_text = "".join(parser.title_chunks).strip()
    if not title_text:
        add_issue(
            category="seo",
            severity="critical",
            points=22,
            title="Missing <title> tag",
            impact="Search engines cannot display an accurate headline in SERPs, severely reducing organic click-through rate.",
            recommendation="Add a unique 45–60 character <title> combining your core value proposition and primary keyword.",
            fix_snippet="<title>Your Brand — High-Converting Value Proposition</title>",
        )
    elif len(title_text) < 25 or len(title_text) > 65:
        add_issue(
            category="seo",
            severity="warning",
            points=10,
            title=f"Suboptimal <title> length ({len(title_text)} chars)",
            impact="Titles under 25 chars miss keyword opportunities; titles over 65 chars get truncated in Google results.",
            recommendation="Rewrite your page <title> to 45–60 characters with primary keywords up front.",
            fix_snippet="<title>Fast Website Audits for Indie Founders | SitePulse</title>",
        )

    meta_desc = next(
        (m.get("content", "").strip() for m in parser.meta_tags if m.get("name", "").lower() == "description"),
        "",
    )
    if not meta_desc:
        add_issue(
            category="seo",
            severity="critical",
            points=18,
            title="Missing meta description",
            impact="Google auto-generates noisy snippets when no meta description exists, lowering organic CTR.",
            recommendation="Write a compelling 130–155 character summary with a clear benefit and call-to-action.",
            fix_snippet='<meta name="description" content="Audit your site speed, SEO, and accessibility in 10 seconds and fix revenue-killing UX issues fast.">',
        )
    elif len(meta_desc) < 70 or len(meta_desc) > 165:
        add_issue(
            category="seo",
            severity="info",
            points=6,
            title=f"Meta description length ({len(meta_desc)} chars) outside 120–160 sweet spot",
            impact="Descriptions outside the ideal range either under-sell your offer or get cut off in search previews.",
            recommendation="Keep meta descriptions between 120 and 155 characters.",
            fix_snippet='<meta name="description" content="Spot slow Core Web Vitals, SEO gaps, and accessibility flaws in seconds. Turn more visitors into paying customers.">',
        )

    h1_list = [h for h in parser.headings if h[0] == 1]
    if len(h1_list) == 0:
        add_issue(
            category="seo",
            severity="critical",
            points=16,
            title="No <h1> headline found",
            impact="Missing an <h1> weakens topical relevance for search crawlers and confuses first-time visitors.",
            recommendation="Use one clear <h1> above the fold stating what you offer and who it helps.",
            fix_snippet="<h1>Turn Slow Pages Into Higher Conversions</h1>",
        )
    elif len(h1_list) > 1:
        add_issue(
            category="seo",
            severity="warning",
            points=8,
            title=f"Multiple <h1> tags detected ({len(h1_list)} found)",
            impact="Competing <h1> headings dilute semantic hierarchy for both search engines and screen readers.",
            recommendation="Keep a single primary <h1> per page and demote secondary section headers to <h2>.",
            fix_snippet="<h1>Primary Page Headline</h1>\n<h2>Supporting Section Title</h2>",
        )

    has_canonical = any(l.get("rel", "").lower() == "canonical" and l.get("href") for l in parser.links)
    if not has_canonical:
        add_issue(
            category="seo",
            severity="warning",
            points=10,
            title="Missing canonical link tag",
            impact="UTM campaign links or trailing-slash duplicates can split ranking equity across duplicate URLs.",
            recommendation="Declare a self-referencing <link rel=\"canonical\"> in <head>.",
            fix_snippet=f'<link rel="canonical" href="{target_url or "https://yourdomain.com/"}">',
        )

    og_props = {m.get("property", "").lower() for m in parser.meta_tags if m.get("property")}
    missing_og = [p for p in ("og:title", "og:description", "og:image") if p not in og_props]
    if missing_og:
        add_issue(
            category="seo",
            severity="warning",
            points=10,
            title=f"Incomplete Open Graph social tags (missing {', '.join(missing_og)})",
            impact="Links shared on X, LinkedIn, Slack, and iMessage display blank previews, slashing social referral clicks.",
            recommendation="Add og:title, og:description, and a 1200×630 og:image meta tag.",
            fix_snippet='<meta property="og:title" content="Your Offer Headline">\n<meta property="og:description" content="Concise social summary.">\n<meta property="og:image" content="https://yourdomain.com/og-card.png">',
        )

    if not parser.has_ld_json:
        add_issue(
            category="seo",
            severity="info",
            points=6,
            title="No JSON-LD structured data found",
            impact="Without Schema.org markup, your pages miss rich search snippets (ratings, pricing, FAQs).",
            recommendation="Add a lightweight application/ld+json script describing your SoftwareApplication, Product, or LocalBusiness.",
            fix_snippet='<script type="application/ld+json">\n{"@context":"https://schema.org","@type":"WebSite","name":"Your Brand","url":"https://yourdomain.com"}\n</script>',
        )

    # ---------------- ACCESSIBILITY (WCAG / web.dev) ----------------
    if not parser.html_lang:
        add_issue(
            category="accessibility",
            severity="critical",
            points=16,
            title="Missing lang attribute on <html>",
            impact="Screen readers cannot select the correct voice pronunciation rules, failing WCAG 3.1.1 Level A.",
            recommendation="Set lang=\"en\" (or the document's primary language) on the root <html> tag.",
            fix_snippet='<html lang="en">',
        )

    imgs_without_alt = [img for img in parser.images if "alt" not in img]
    if imgs_without_alt:
        add_issue(
            category="accessibility",
            severity="critical",
            points=min(22, 10 + 4 * len(imgs_without_alt)),
            title=f"{len(imgs_without_alt)} image(s) missing alt attributes",
            impact="Assistive technologies read raw filenames aloud; also hurts Google Image SEO and fails WCAG 1.1.1.",
            recommendation="Add descriptive alt text for informative images, or alt=\"\" for purely decorative ones.",
            fix_snippet='<img src="dashboard.webp" width="800" height="500" alt="Analytics dashboard showing monthly revenue growth">',
        )

    orphaned_inputs = []
    for inp in parser.inputs:
        inp_id = inp.get("id", "")
        has_label = (
            bool(inp.get("_wrapped_by_label"))
            or (inp_id and inp_id in parser.labels_for)
            or bool(inp.get("aria-label", "").strip())
            or bool(inp.get("aria-labelledby", "").strip())
        )
        if not has_label:
            orphaned_inputs.append(inp)
    if orphaned_inputs:
        add_issue(
            category="accessibility",
            severity="critical",
            points=min(22, 12 + 4 * len(orphaned_inputs)),
            title=f"{len(orphaned_inputs)} form input(s) missing an associated <label>",
            impact="Placeholder-only inputs fail WCAG 1.3.1 / 3.3.2, break screen readers, and lower checkout completion rates.",
            recommendation="Pair every input with a visible <label for=\"...\"> (and appropriate autocomplete attribute).",
            fix_snippet='<label for="email">Work email</label>\n<input id="email" name="email" type="email" autocomplete="email" required>',
        )

    unnamed_controls = [
        el
        for el in parser.interactive_elements
        if not (el["text"].strip() or el["aria_label"] or el["aria_labelledby"] or el["title"] or el["has_img_alt"])
    ]
    if unnamed_controls:
        add_issue(
            category="accessibility",
            severity="critical",
            points=min(18, 10 + 4 * len(unnamed_controls)),
            title=f"{len(unnamed_controls)} button/link(s) have no accessible name",
            impact="Icon-only buttons without aria-label announce as silent or 'button' to assistive tech users.",
            recommendation="Add clear inner text or an aria-label describing the button's action.",
            fix_snippet='<button type="button" aria-label="Open navigation menu">...</button>',
        )

    if not parser.has_main:
        add_issue(
            category="accessibility",
            severity="warning",
            points=10,
            title="Missing <main> landmark",
            impact="Keyboard and screen-reader users cannot jump directly past navigation to primary content.",
            recommendation="Wrap the page's core content inside a single semantic <main> element.",
            fix_snippet="<main id=\"content\">\n  <!-- Primary page content -->\n</main>",
        )

    skipped_levels = []
    prev_lvl = 0
    for lvl, _ in parser.headings:
        if prev_lvl and lvl > prev_lvl + 1:
            skipped_levels.append(f"h{prev_lvl} → h{lvl}")
        prev_lvl = lvl
    if skipped_levels:
        add_issue(
            category="accessibility",
            severity="warning",
            points=9,
            title=f"Skipped heading level(s): {', '.join(skipped_levels[:3])}",
            impact="Jumping heading levels breaks document outline navigation for screen readers.",
            recommendation="Keep heading levels sequential (h1 → h2 → h3) and style visual size with CSS classes.",
            fix_snippet='<h2 class="text-sm uppercase">Section Subheading</h2>',
        )

    if parser.positive_tabindex:
        add_issue(
            category="accessibility",
            severity="warning",
            points=8,
            title=f"Positive tabindex anti-pattern ({len(parser.positive_tabindex)} element(s))",
            impact="tabindex > 0 hijacks natural DOM keyboard tab order and confuses keyboard-only visitors.",
            recommendation="Remove positive tabindex values and rely on natural DOM order or tabindex=\"0\".",
            fix_snippet='<a href="/buy">Buy now</a>',
        )

    # ---------------- SECURITY & TRUST ----------------
    if target_url.startswith("http://"):
        add_issue(
            category="security",
            severity="critical",
            points=35,
            title="Site served over insecure HTTP",
            impact="Chrome marks HTTP sites 'Not Secure', destroying checkout trust and hurting Google rankings.",
            recommendation="Enable HTTPS with TLS 1.3 (e.g., Let's Encrypt / Cloudflare) and 301 redirect all HTTP traffic.",
            fix_snippet="Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        )

    if parser.http_asset_urls:
        add_issue(
            category="security",
            severity="critical",
            points=18,
            title=f"{len(parser.http_asset_urls)} mixed-content http:// asset reference(s)",
            impact="Browsers block insecure http:// scripts/images on HTTPS pages, breaking layouts and triggering warnings.",
            recommendation="Update all asset URLs to HTTPS or root-relative paths.",
            fix_snippet='<img src="https://yourdomain.com/logo.webp" alt="Brand logo">',
        )

    if hdrs:
        if "strict-transport-security" not in hdrs and not target_url.startswith("http://"):
            add_issue(
                category="security",
                severity="warning",
                points=14,
                title="Missing Strict-Transport-Security (HSTS) header",
                impact="Without HSTS, first-time visitors are vulnerable to SSL-stripping downgrade attacks.",
                recommendation="Send the HSTS response header with at least a 1-year max-age.",
                fix_snippet="Strict-Transport-Security: max-age=31536000; includeSubDomains",
            )
        if "content-security-policy" not in hdrs:
            add_issue(
                category="security",
                severity="warning",
                points=15,
                title="Missing Content-Security-Policy (CSP) header",
                impact="Lack of CSP increases exposure to cross-site scripting (XSS) and unauthorized third-party skimmers.",
                recommendation="Deploy a baseline CSP restricting scripts, frames, and form actions to trusted origins.",
                fix_snippet="Content-Security-Policy: default-src 'self'; img-src 'self' https: data:; object-src 'none'; frame-ancestors 'none'",
            )
        if "x-content-type-options" not in hdrs:
            add_issue(
                category="security",
                severity="info",
                points=8,
                title="Missing X-Content-Type-Options: nosniff header",
                impact="Allows browsers to MIME-sniff responses away from declared content types.",
                recommendation="Add X-Content-Type-Options: nosniff on all HTTP responses.",
                fix_snippet="X-Content-Type-Options: nosniff",
            )
        if "x-frame-options" not in hdrs and "frame-ancestors" not in hdrs.get("content-security-policy", ""):
            add_issue(
                category="security",
                severity="info",
                points=8,
                title="Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
                impact="Attackers could embed your checkout or dashboard inside a hidden iframe.",
                recommendation="Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
                fix_snippet="X-Frame-Options: DENY",
            )
    else:
        # HTML-only paste mode note (small penalty for unknown headers)
        add_issue(
            category="security",
            severity="info",
            points=10,
            title="HTTP security headers not verified (raw HTML mode)",
            impact="Scanning raw HTML cannot verify HSTS, CSP, or X-Frame-Options response headers.",
            recommendation="Run a live URL scan once deployed to verify your server's TLS and HTTP security headers.",
            fix_snippet="Strict-Transport-Security: max-age=31536000; includeSubDomains\nX-Content-Type-Options: nosniff\nX-Frame-Options: DENY",
        )

    # Sort issues: critical first, then warning, then info, highest penalty first
    sev_order = {"critical": 0, "warning": 1, "info": 2}
    issues.sort(key=lambda x: (sev_order.get(x["severity"], 3), -x["points_deducted"]))

    scores = {
        k: max(12, min(100, 100 - v)) for k, v in penalties.items()
    }
    overall_score = round(
        scores["performance"] * 0.35
        + scores["seo"] * 0.25
        + scores["accessibility"] * 0.25
        + scores["security"] * 0.15
    )

    metrics = {
        "html_kb": round(byte_size / 1024, 1),
        "ttfb_ms": ttfb_ms,
        "image_count": len(parser.images),
        "script_count": len(parser.scripts),
        "blocking_scripts": len(blocking_scripts),
        "heading_count": len(parser.headings),
        "title_length": len(title_text),
        "meta_desc_length": len(meta_desc),
    }

    return {
        "target_label": target_label,
        "target_url": target_url,
        "source_type": source_type,
        "overall_score": overall_score,
        "grade": _score_to_grade(overall_score),
        "scores": scores,
        "metrics": metrics,
        "issues": issues,
    }


def apply_plan_gating(audit: dict[str, Any], plan_limits: dict[str, Any]) -> dict[str, Any]:
    """Mask locked issues & code fixes on the Free tier to drive Pro/Agency conversions."""
    visible_cap = int(plan_limits["visible_issues"])
    allow_fixes = bool(plan_limits["code_fixes"])
    all_issues = audit.get("issues", [])

    gated_issues: list[dict[str, Any]] = []
    locked_count = 0
    for idx, issue in enumerate(all_issues):
        if idx < visible_cap:
            item = dict(issue)
            if not allow_fixes:
                item["fix_locked"] = True
                item["fix_snippet"] = ""
            else:
                item["fix_locked"] = False
            gated_issues.append(item)
        else:
            locked_count += 1
            gated_issues.append(
                {
                    "id": issue["id"],
                    "category": issue["category"],
                    "severity": issue["severity"],
                    "points_deducted": issue["points_deducted"],
                    "title": issue["title"],
                    "impact": "Upgrade to Pro to inspect full root-cause impact and copy-paste remediation code.",
                    "recommendation": "",
                    "fix_snippet": "",
                    "cwv_metric": issue.get("cwv_metric", ""),
                    "locked": True,
                    "fix_locked": True,
                }
            )

    out = dict(audit)
    out["issues"] = gated_issues
    out["total_issues"] = len(all_issues)
    out["locked_issues_count"] = locked_count
    out["fixes_unlocked"] = allow_fixes
    return out
