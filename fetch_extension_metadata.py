#!/usr/bin/env python3
"""
Fetch browser extension metadata (name + description) from store pages/APIs.

Supported:
  - Chrome Web Store (Chrome extension ID, 32 chars: [a-p0-9]{32})
  - Microsoft Edge Add-ons (uses Chrome-style extension IDs)
  - Firefox Add-ons (AMO) via slug or AMO URL

Notes:
  - Chrome/Edge use 32-char extension IDs. Firefox generally uses *slugs* on AMO
    (e.g. "ublock-origin") rather than a stable public "extension id" URL key.
  - For Firefox, provide `firefox:<slug>` or an AMO URL.

Examples:
  python fetch_extension_metadata.py ghbmnnjooekpmoecnnnilnnbdlolhkhi
  python fetch_extension_metadata.py edge:ghbmnnjooekpmoecnnnilnnbdlolhkhi
  python fetch_extension_metadata.py firefox:ublock-origin
  python fetch_extension_metadata.py https://addons.mozilla.org/firefox/addon/ublock-origin/
  python fetch_extension_metadata.py --input malicious.txt --csv out.csv
  type malicious.txt | python fetch_extension_metadata.py --stdin
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Iterable, Optional


CHROME_ID_RE = re.compile(r"(?i)\b[a-p0-9]{32}\b")
AMO_URL_RE = re.compile(r"(?i)\bhttps?://addons\.mozilla\.org/[^\\s\"']*/addon/(?P<slug>[a-z0-9-]+)/")


@dataclass(frozen=True)
class ExtensionMetadata:
    store: str
    identifier: str
    name: str
    description: str
    store_url: str
    status: str


def _default_headers() -> dict[str, str]:
    # A realistic UA helps avoid bot blocks; keep it static/deterministic.
    return {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "en-US,en;q=0.9",
    }


def _fetch_html(url: str, timeout_sec: int, headers: dict[str, str]) -> tuple[str, str]:
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        final_url = resp.geturl()
        raw = resp.read()
        # Best-effort charset detection; default UTF-8.
        content_type = resp.headers.get("Content-Type", "")
        charset = "utf-8"
        m = re.search(r"charset=([^\s;]+)", content_type, re.IGNORECASE)
        if m:
            charset = m.group(1).strip("\"'")
        html = raw.decode(charset, errors="replace")
        return final_url, html


def _extract_first_meta(html: str, key: str, *, attr: str) -> str:
    # attr: "property" or "name" or "itemprop"
    # Keep it forgiving: allow whitespace variations and single/double quotes.
    pattern = re.compile(
        rf"""<meta\s+[^>]*{attr}\s*=\s*(['"]){re.escape(key)}\1[^>]*content\s*=\s*(['"])(?P<v>.*?)\2""",
        re.IGNORECASE | re.DOTALL,
    )
    m = pattern.search(html)
    if not m:
        return ""
    v = m.group("v")
    v = re.sub(r"\s+", " ", v).strip()
    return v


def _extract_title(html: str) -> str:
    m = re.search(r"<title>\s*(?P<t>[^<]+?)\s*</title>", html, re.IGNORECASE | re.DOTALL)
    if not m:
        return ""
    t = re.sub(r"\s+", " ", m.group("t")).strip()
    # Most pages use: "<name> - Chrome Web Store"
    t = re.sub(r"\s*-\s*Chrome Web Store\s*$", "", t, flags=re.IGNORECASE).strip()
    return t


def _extract_jsonld_fields(html: str) -> tuple[str, str]:
    # There may be multiple JSON-LD scripts; return the first plausible (name, description).
    scripts = re.findall(
        r"""<script[^>]+type\s*=\s*(['"])application/ld\+json\1[^>]*>(?P<json>.*?)</script>""",
        html,
        flags=re.IGNORECASE | re.DOTALL,
    )
    for _quote, blob in scripts:
        blob = blob.strip()
        if not blob:
            continue
        try:
            data = json.loads(blob)
        except json.JSONDecodeError:
            continue

        def walk(obj) -> Iterable[dict]:
            if isinstance(obj, dict):
                yield obj
                for v in obj.values():
                    yield from walk(v)
            elif isinstance(obj, list):
                for it in obj:
                    yield from walk(it)

        for node in walk(data):
            name = node.get("name") if isinstance(node.get("name"), str) else ""
            desc = node.get("description") if isinstance(node.get("description"), str) else ""
            if name or desc:
                name = re.sub(r"\s+", " ", name).strip()
                desc = re.sub(r"\s+", " ", desc).strip()
                return name, desc
    return "", ""


def _strip_suffix(value: str, suffix: str) -> str:
    return re.sub(rf"\s*-\s*{re.escape(suffix)}\s*$", "", value, flags=re.IGNORECASE).strip()


def _pick_localized(value) -> str:
    # AMO API returns localized dicts in some fields.
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for k in ("en-US", "en"):
            if k in value and isinstance(value[k], str):
                return value[k]
        for v in value.values():
            if isinstance(v, str):
                return v
    return ""


def _fetch_json(url: str, timeout_sec: int, headers: dict[str, str]) -> tuple[str, object]:
    final_url, html = _fetch_html(url, timeout_sec=timeout_sec, headers=headers)
    return final_url, json.loads(html)


def fetch_chrome_web_store(
    extension_id: str,
    *,
    timeout_sec: int,
    retries: int,
    sleep_sec: float,
    hl: str,
    gl: str,
    headers: dict[str, str],
) -> ExtensionMetadata:
    extension_id = extension_id.strip().lower()
    if not CHROME_ID_RE.fullmatch(extension_id):
        return ExtensionMetadata(
            store="chrome",
            identifier=extension_id,
            name="",
            description="",
            store_url="",
            status="invalid_identifier",
        )

    url = f"https://chromewebstore.google.com/detail/{extension_id}?hl={urllib.parse.quote(hl)}&gl={urllib.parse.quote(gl)}"
    last_err = ""
    for attempt in range(retries):
        try:
            final_url, html = _fetch_html(url, timeout_sec=timeout_sec, headers=headers)
            og_title = _extract_first_meta(html, "og:title", attr="property")
            og_desc = _extract_first_meta(html, "og:description", attr="property")
            meta_desc = _extract_first_meta(html, "description", attr="name")
            item_desc = _extract_first_meta(html, "description", attr="itemprop")
            jsonld_name, jsonld_desc = _extract_jsonld_fields(html)
            title = _extract_title(html)

            name = (og_title or jsonld_name or title).strip()
            name = _strip_suffix(name, "Chrome Web Store")
            description = (og_desc or jsonld_desc or meta_desc or item_desc).strip()
            status = "ok" if (name or description) else "no_metadata_found"
            return ExtensionMetadata(
                store="chrome",
                identifier=extension_id,
                name=name,
                description=description,
                store_url=final_url,
                status=status,
            )
        except urllib.error.HTTPError as e:
            last_err = f"http_error_{getattr(e, 'code', '')}".strip("_")
        except urllib.error.URLError:
            last_err = "url_error"
        except TimeoutError:
            last_err = "timeout"
        except Exception as e:  # noqa: BLE001
            last_err = f"error_{type(e).__name__}"

        if attempt < retries - 1:
            time.sleep(sleep_sec * (2**attempt))

    return ExtensionMetadata(
        store="chrome",
        identifier=extension_id,
        name="",
        description="",
        store_url="",
        status=last_err or "failed",
    )


def fetch_edge_addons(
    extension_id: str,
    *,
    timeout_sec: int,
    retries: int,
    sleep_sec: float,
    headers: dict[str, str],
) -> ExtensionMetadata:
    extension_id = extension_id.strip().lower()
    if not CHROME_ID_RE.fullmatch(extension_id):
        return ExtensionMetadata(
            store="edge",
            identifier=extension_id,
            name="",
            description="",
            store_url="",
            status="invalid_identifier",
        )

    url = f"https://microsoftedge.microsoft.com/addons/detail/{extension_id}"
    last_err = ""
    for attempt in range(retries):
        try:
            final_url, html = _fetch_html(url, timeout_sec=timeout_sec, headers=headers)
            og_title = _extract_first_meta(html, "og:title", attr="property")
            og_desc = _extract_first_meta(html, "og:description", attr="property")
            meta_desc = _extract_first_meta(html, "description", attr="name")
            jsonld_name, jsonld_desc = _extract_jsonld_fields(html)
            title = _extract_title(html)

            name = (og_title or jsonld_name or title).strip()
            name = _strip_suffix(name, "Microsoft Edge Addons")
            name = _strip_suffix(name, "Microsoft Edge Add-ons")
            description = (og_desc or jsonld_desc or meta_desc).strip()

            # Guardrail: Edge sometimes returns a generic landing page for unknown IDs.
            generic_titles = {
                "microsoft edge add-ons",
                "microsoft edge addons",
                "microsoft edge extensions",
                "extensions for microsoft edge",
            }
            if name.lower().strip() in generic_titles:
                name = ""
            if description.lower().strip().startswith("make microsoft edge your own with extensions"):
                description = ""

            status = "ok" if (name or description) else "not_found_or_blocked"
            return ExtensionMetadata(
                store="edge",
                identifier=extension_id,
                name=name,
                description=description,
                store_url=final_url,
                status=status,
            )
        except urllib.error.HTTPError as e:
            last_err = f"http_error_{getattr(e, 'code', '')}".strip("_")
        except urllib.error.URLError:
            last_err = "url_error"
        except TimeoutError:
            last_err = "timeout"
        except Exception as e:  # noqa: BLE001
            last_err = f"error_{type(e).__name__}"

        if attempt < retries - 1:
            time.sleep(sleep_sec * (2**attempt))

    return ExtensionMetadata(
        store="edge",
        identifier=extension_id,
        name="",
        description="",
        store_url="",
        status=last_err or "failed",
    )


def fetch_firefox_amo(
    slug_or_url: str,
    *,
    timeout_sec: int,
    retries: int,
    sleep_sec: float,
    headers: dict[str, str],
) -> ExtensionMetadata:
    raw = slug_or_url.strip()
    slug = raw
    if raw.lower().startswith("http://") or raw.lower().startswith("https://"):
        try:
            u = urllib.parse.urlparse(raw)
        except Exception:  # noqa: BLE001
            u = None
        if u and u.netloc.lower().endswith("addons.mozilla.org"):
            parts = [p for p in u.path.split("/") if p]
            # Expect .../addon/<slug>/...
            if "addon" in parts:
                i = parts.index("addon")
                if i + 1 < len(parts):
                    slug = parts[i + 1]
    slug = slug.strip().strip("/")

    if not re.fullmatch(r"[a-z0-9-]{2,}", slug, flags=re.IGNORECASE):
        return ExtensionMetadata(
            store="firefox",
            identifier=raw,
            name="",
            description="",
            store_url="",
            status="invalid_identifier",
        )

    api_url = f"https://addons.mozilla.org/api/v5/addons/addon/{urllib.parse.quote(slug)}/"
    last_err = ""
    for attempt in range(retries):
        try:
            final_url, data = _fetch_json(api_url, timeout_sec=timeout_sec, headers=headers)
            if not isinstance(data, dict):
                raise ValueError("Unexpected API response")
            name = _pick_localized(data.get("name"))
            # Prefer summary; fallback to description (may contain HTML).
            description = _pick_localized(data.get("summary")) or _pick_localized(data.get("description"))
            store_url = data.get("url") if isinstance(data.get("url"), str) else ""
            status = "ok" if (name or description) else "no_metadata_found"
            return ExtensionMetadata(
                store="firefox",
                identifier=slug,
                name=re.sub(r"\s+", " ", name).strip(),
                description=re.sub(r"\s+", " ", description).strip(),
                store_url=store_url or final_url,
                status=status,
            )
        except urllib.error.HTTPError as e:
            last_err = f"http_error_{getattr(e, 'code', '')}".strip("_")
        except urllib.error.URLError:
            last_err = "url_error"
        except TimeoutError:
            last_err = "timeout"
        except Exception as e:  # noqa: BLE001
            last_err = f"error_{type(e).__name__}"

        if attempt < retries - 1:
            time.sleep(sleep_sec * (2**attempt))

    return ExtensionMetadata(
        store="firefox",
        identifier=slug,
        name="",
        description="",
        store_url="",
        status=last_err or "failed",
    )


def _iter_chrome_ids_from_text(text: str) -> list[str]:
    return sorted({m.group(0).lower() for m in CHROME_ID_RE.finditer(text)})


def _iter_firefox_from_text(text: str) -> list[str]:
    return sorted({m.group("slug").lower() for m in AMO_URL_RE.finditer(text)})


def _read_text_file(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def _parse_identifier(token: str) -> tuple[str, str]:
    """
    Returns (store_hint, identifier). store_hint may be 'auto'.
    Supports prefixes: chrome:, edge:, firefox:
    """
    token = token.strip()
    m = re.match(r"^(?P<prefix>chrome|edge|firefox)\s*:\s*(?P<rest>.+)$", token, flags=re.IGNORECASE)
    if m:
        return m.group("prefix").lower(), m.group("rest").strip()
    return "auto", token


def fetch_any(
    token: str,
    *,
    timeout_sec: int,
    retries: int,
    sleep_sec: float,
    hl: str,
    gl: str,
    headers: dict[str, str],
    store_mode: str,
) -> ExtensionMetadata:
    prefix_hint, ident = _parse_identifier(token)
    hint = prefix_hint if prefix_hint != "auto" else store_mode

    # If the user passed a URL, route based on host.
    if ident.lower().startswith(("http://", "https://")):
        try:
            u = urllib.parse.urlparse(ident)
        except Exception:  # noqa: BLE001
            u = None
        if u and u.netloc.lower().endswith("addons.mozilla.org"):
            return fetch_firefox_amo(
                ident, timeout_sec=timeout_sec, retries=retries, sleep_sec=sleep_sec, headers=headers
            )
        # Chrome Web Store URLs can embed the ID at the end.
        if u and u.netloc.lower().endswith("chromewebstore.google.com"):
            ids = _iter_chrome_ids_from_text(ident)
            if ids:
                return fetch_chrome_web_store(
                    ids[0],
                    timeout_sec=timeout_sec,
                    retries=retries,
                    sleep_sec=sleep_sec,
                    hl=hl,
                    gl=gl,
                    headers=headers,
                )

    # Firefox explicit hint only (avoid guessing random words).
    if hint == "firefox":
        return fetch_firefox_amo(ident, timeout_sec=timeout_sec, retries=retries, sleep_sec=sleep_sec, headers=headers)

    # Chrome/Edge: 32-char IDs.
    m = CHROME_ID_RE.search(ident)
    if m:
        ext_id = m.group(0).lower()
        if hint == "edge":
            return fetch_edge_addons(ext_id, timeout_sec=timeout_sec, retries=retries, sleep_sec=sleep_sec, headers=headers)
        if hint == "chrome":
            return fetch_chrome_web_store(
                ext_id,
                timeout_sec=timeout_sec,
                retries=retries,
                sleep_sec=sleep_sec,
                hl=hl,
                gl=gl,
                headers=headers,
            )

        # auto: try Chrome first, then Edge if Chrome yields no metadata.
        chrome_meta = fetch_chrome_web_store(
            ext_id,
            timeout_sec=timeout_sec,
            retries=retries,
            sleep_sec=sleep_sec,
            hl=hl,
            gl=gl,
            headers=headers,
        )
        if chrome_meta.status == "ok" and (chrome_meta.name or chrome_meta.description):
            return chrome_meta
        edge_meta = fetch_edge_addons(ext_id, timeout_sec=timeout_sec, retries=retries, sleep_sec=sleep_sec, headers=headers)
        if edge_meta.status == "ok" and (edge_meta.name or edge_meta.description):
            return edge_meta
        # Return Chrome result as primary if both fail.
        return chrome_meta

    return ExtensionMetadata(
        store=hint if hint != "auto" else "auto",
        identifier=ident,
        name="",
        description="",
        store_url="",
        status="unrecognized_identifier",
    )


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description="Fetch browser extension name + description by store identifier.")
    p.add_argument("identifiers", nargs="*", help="IDs/slugs/URLs (optionally prefixed with chrome:/edge:/firefox:).")
    p.add_argument("--store", choices=["auto", "chrome", "edge", "firefox"], default="auto", help="Store mode (default: auto).")
    p.add_argument("--input", help="Read identifiers from a text/CSV file (Chrome IDs + AMO URLs are auto-extracted).")
    p.add_argument("--stdin", action="store_true", help="Read identifiers from stdin (Chrome IDs + AMO URLs are auto-extracted).")
    p.add_argument("--csv", help="Write CSV output to this path (default: stdout).")
    p.add_argument("--json", dest="json_out", help="Write JSON output to this path (default: none).")
    p.add_argument("--timeout", type=int, default=30, help="Request timeout in seconds (default: 30).")
    p.add_argument("--retries", type=int, default=3, help="Retries per ID (default: 3).")
    p.add_argument("--sleep", type=float, default=0.5, help="Base sleep between retries (default: 0.5).")
    p.add_argument("--hl", default="en", help="Chrome Web Store hl param (default: en).")
    p.add_argument("--gl", default="US", help="Chrome Web Store gl param (default: US).")
    args = p.parse_args(argv)

    identifiers: set[str] = set()
    for v in args.identifiers:
        identifiers.add(v.strip())
    if args.input:
        txt = _read_text_file(args.input)
        identifiers.update(_iter_chrome_ids_from_text(txt))
        identifiers.update([f"firefox:{s}" for s in _iter_firefox_from_text(txt)])
    if args.stdin:
        txt = sys.stdin.read()
        identifiers.update(_iter_chrome_ids_from_text(txt))
        identifiers.update([f"firefox:{s}" for s in _iter_firefox_from_text(txt)])

    ordered = sorted({x for x in identifiers if x})
    if not ordered:
        p.error("No identifiers provided (use positional args, --input, or --stdin).")

    headers = _default_headers()
    results: list[ExtensionMetadata] = []
    for idx, token in enumerate(ordered, start=1):
        meta = fetch_any(
            token,
            timeout_sec=args.timeout,
            retries=args.retries,
            sleep_sec=args.sleep,
            hl=args.hl,
            gl=args.gl,
            headers=headers,
            store_mode=args.store,
        )
        results.append(meta)
        print(f"[{idx}/{len(ordered)}] {token} -> {meta.store}:{meta.status}", file=sys.stderr)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump([r.__dict__ for r in results], f, ensure_ascii=False, indent=2)

    out_f = sys.stdout
    close_out = False
    if args.csv:
        out_f = open(args.csv, "w", encoding="utf-8", newline="")
        close_out = True

    try:
        w = csv.DictWriter(
            out_f,
            fieldnames=["Store", "Identifier", "Name", "Description", "StoreUrl", "Status"],
        )
        w.writeheader()
        for r in results:
            w.writerow(
                {
                    "Store": r.store,
                    "Identifier": r.identifier,
                    "Name": r.name,
                    "Description": r.description,
                    "StoreUrl": r.store_url,
                    "Status": r.status,
                }
            )
    finally:
        if close_out:
            out_f.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
