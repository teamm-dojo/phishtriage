"""Offline URL extractor for email plain-text and HTML MIME bodies."""

from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from typing import Iterable

from app.urls.models import ExtractedUrlCandidate

_PLAIN_URL_RE = re.compile(
    r"(?i)(?:https?|hxxps?|ftp)://[^\s<>'\"\]]+|(?<![/@\w])www\.[a-z0-9.-]+\.[a-z]{2,}(?:/[^\s<>'\"\]]*)?"
)
_META_REFRESH_URL_RE = re.compile(r"(?i)\burl\s*=\s*['\"]?([^'\"\s;>]+)")
_CSS_URL_RE = re.compile(r"(?i)url\(\s*['\"]?([^'\"\)\s]+)['\"]?\s*\)")

_TRAILING_PUNCT = ".,;:!?)]}\"'>"


def _clean_extracted_url(raw: str) -> str:
    cleaned = html.unescape(raw).strip()
    while cleaned and cleaned[-1] in _TRAILING_PUNCT:
        if cleaned[-1] == ")" and cleaned.count("(") >= cleaned.count(")"):
            break
        cleaned = cleaned[:-1]
    if cleaned.lower().startswith("www."):
        cleaned = f"http://{cleaned}"
    return cleaned


class _HtmlUrlParser(HTMLParser):
    """Extract URLs and anchor text from HTML tags safely without executing anything."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.candidates: list[ExtractedUrlCandidate] = []
        self.visible_text_chunks: list[str] = []
        self._in_anchor = False
        self._current_href: str | None = None
        self._anchor_text_parts: list[str] = []
        self._skip_text_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs if k}

        if tag_l in {"script", "style"}:
            self._skip_text_depth += 1

        if tag_l == "a":
            href = attr_map.get("href")
            self._in_anchor = True
            self._current_href = href if href else None
            self._anchor_text_parts = []
        elif tag_l == "form" and attr_map.get("action"):
            self._add_candidate(attr_map["action"], "html_form_action")
        elif tag_l in {"img", "iframe", "script", "embed", "source"} and attr_map.get("src"):
            self._add_candidate(attr_map["src"], f"html_{tag_l}_src")
        elif tag_l in {"area", "link", "base"} and attr_map.get("href"):
            self._add_candidate(attr_map["href"], f"html_{tag_l}_href")
        elif tag_l == "meta":
            http_equiv = attr_map.get("http-equiv", "").lower()
            content = attr_map.get("content", "")
            if http_equiv == "refresh" and content:
                match = _META_REFRESH_URL_RE.search(content)
                if match:
                    self._add_candidate(match.group(1), "html_meta_refresh")

        style_val = attr_map.get("style", "")
        if style_val:
            for match in _CSS_URL_RE.finditer(style_val):
                self._add_candidate(match.group(1), "html_style_url")

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in {"script", "style"} and self._skip_text_depth > 0:
            self._skip_text_depth -= 1

        if tag_l == "a" and self._in_anchor:
            anchor_text = " ".join("".join(self._anchor_text_parts).split()) or None
            if self._current_href:
                self._add_candidate(
                    self._current_href,
                    "html_a_href",
                    anchor_text=anchor_text,
                )
            self._in_anchor = False
            self._current_href = None
            self._anchor_text_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_anchor:
            self._anchor_text_parts.append(data)
        elif self._skip_text_depth == 0:
            self.visible_text_chunks.append(data)

    def _add_candidate(
        self, raw_val: str, source: str, *, anchor_text: str | None = None
    ) -> None:
        cleaned = _clean_extracted_url(raw_val)
        if not cleaned:
            return
        lower = cleaned.lower()
        if lower.startswith("#") or lower.startswith("cid:") or lower.startswith("mailto:"):
            return
        if lower.startswith(("http://", "https://", "hxxp://", "hxxps://", "ftp://", "javascript:", "data:", "vbscript:", "file:", "//")):
            self.candidates.append(
                ExtractedUrlCandidate(
                    raw_url=cleaned,
                    source=source,
                    anchor_text=anchor_text,
                )
            )


def extract_urls_from_text(
    text: str | None, *, source: str = "text_plain"
) -> list[ExtractedUrlCandidate]:
    """Extract URL candidates from plain text."""
    if not text:
        return []
    candidates: list[ExtractedUrlCandidate] = []
    for match in _PLAIN_URL_RE.finditer(text):
        cleaned = _clean_extracted_url(match.group(0))
        if cleaned:
            candidates.append(ExtractedUrlCandidate(raw_url=cleaned, source=source))
    return candidates


def extract_urls_from_html(html_content: str | None) -> list[ExtractedUrlCandidate]:
    """Extract URL candidates from HTML attributes and visible HTML text."""
    if not html_content:
        return []
    parser = _HtmlUrlParser()
    try:
        parser.feed(html_content)
        parser.close()
    except Exception:
        pass

    results = list(parser.candidates)
    visible_text = " ".join(parser.visible_text_chunks)
    results.extend(extract_urls_from_text(visible_text, source="html_text"))
    return results


def extract_urls_from_parts(
    *,
    plain_texts: Iterable[str | None] = (),
    html_parts: Iterable[str | None] = (),
    explicit_urls: Iterable[str] = (),
) -> list[ExtractedUrlCandidate]:
    """Combine URL candidates extracted from text, HTML, and explicit inputs."""
    candidates: list[ExtractedUrlCandidate] = []
    for text in plain_texts:
        candidates.extend(extract_urls_from_text(text, source="text_plain"))
    for html_doc in html_parts:
        candidates.extend(extract_urls_from_html(html_doc))
    for raw in explicit_urls:
        cleaned = _clean_extracted_url(raw)
        if cleaned:
            candidates.append(ExtractedUrlCandidate(raw_url=cleaned, source="direct_input"))
    return candidates
