"""Email parser supporting both raw .eml (RFC 822/MIME) and plain .txt files,
as well as structured JSON payloads (for the web API and Gmail add-on).
"""

from __future__ import annotations

import hashlib
import re
from email import policy
from email.parser import BytesParser, Parser
from email.utils import parseaddr
from typing import Iterable

from .models import AttachmentInfo, ParsedEmail

# Matches informal text-file attachment declarations, e.g.:
# "Attachment: invoice.pdf.exe" or "Attachments: file1.zip, file2.docm"
_TEXT_ATTACHMENT_RE = re.compile(
    r"(?im)^attachments?\s*:\s*(.+)$"
)

# Matches simple email header lines at the top of plain text files
_HEADER_LINE_RE = re.compile(
    r"^(From|Reply-To|To|Subject|Date|Return-Path|Authentication-Results|Received-SPF)\s*:",
    re.IGNORECASE,
)


def compute_content_hash(raw_content: str | bytes) -> str:
    """Compute a deterministic SHA-256 fingerprint for caching and deduplication."""
    if isinstance(raw_content, str):
        data = raw_content.strip().encode("utf-8", errors="replace")
    else:
        data = raw_content.strip()
    return hashlib.sha256(data).hexdigest()


def _extract_text_attachments(text: str) -> list[AttachmentInfo]:
    """Find attachment filenames referenced in plain-text emails."""
    found: list[AttachmentInfo] = []
    seen: set[str] = set()
    for match in _TEXT_ATTACHMENT_RE.finditer(text):
        raw_list = match.group(1)
        for item in re.split(r"[,;]", raw_list):
            # Strip trailing size annotations like "(245 KB)"
            cleaned = re.sub(r"\s*\([^)]*\)\s*$", "", item).strip().strip("\"'")
            if cleaned and "." in cleaned and cleaned.lower() not in seen:
                seen.add(cleaned.lower())
                found.append(AttachmentInfo(filename=cleaned))
    return found


def _looks_like_rfc822(text: str) -> bool:
    """Heuristic check: does the input start with email headers like From:/Subject:?"""
    lines = text.lstrip("\ufeff\r\n").splitlines()[:15]
    header_hits = sum(1 for line in lines if _HEADER_LINE_RE.match(line))
    return header_hits >= 1


def parse_email_bytes(raw_bytes: bytes) -> ParsedEmail:
    """Parse raw bytes of an .eml or .txt email file into a ParsedEmail."""
    decoded = raw_bytes.decode("utf-8", errors="replace")
    content_hash = compute_content_hash(raw_bytes)

    if not _looks_like_rfc822(decoded):
        # Pure plain-text body with no header block
        return ParsedEmail(
            body=decoded,
            raw_text=decoded,
            attachments=_extract_text_attachments(decoded),
            content_hash=content_hash,
        )

    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    return _from_email_message(msg, raw_text=decoded, content_hash=content_hash)


def parse_email_text(raw_text: str) -> ParsedEmail:
    """Parse a raw email string (.eml or .txt content) into a ParsedEmail."""
    content_hash = compute_content_hash(raw_text)

    if not _looks_like_rfc822(raw_text):
        return ParsedEmail(
            body=raw_text,
            raw_text=raw_text,
            attachments=_extract_text_attachments(raw_text),
            content_hash=content_hash,
        )

    msg = Parser(policy=policy.default).parsestr(raw_text)
    return _from_email_message(msg, raw_text=raw_text, content_hash=content_hash)


def build_parsed_email(
    *,
    sender: str = "",
    reply_to: str = "",
    subject: str = "",
    body: str = "",
    html_body: str = "",
    headers: dict[str, str] | None = None,
    attachments: Iterable[str | dict[str, str | int]] | None = None,
) -> ParsedEmail:
    """Build a ParsedEmail from structured fields (used by JSON API & Gmail add-on)."""
    display_name, sender_addr = parseaddr(sender)
    _, reply_to_addr = parseaddr(reply_to)

    parsed_attachments: list[AttachmentInfo] = []
    for item in attachments or []:
        if isinstance(item, str):
            parsed_attachments.append(AttachmentInfo(filename=item))
        elif isinstance(item, dict) and item.get("filename"):
            parsed_attachments.append(
                AttachmentInfo(
                    filename=str(item["filename"]),
                    content_type=str(item.get("content_type", "")),
                    size_bytes=int(item.get("size_bytes", 0)),
                )
            )

    # Also catch any attachment lines mentioned in the plain text body
    existing_names = {a.filename.lower() for a in parsed_attachments}
    for text_att in _extract_text_attachments(body):
        if text_att.filename.lower() not in existing_names:
            parsed_attachments.append(text_att)

    normalized_headers = {k.lower(): v for k, v in (headers or {}).items()}
    canonical = f"{sender}|{reply_to}|{subject}|{body}|{html_body}|{','.join(a.filename for a in parsed_attachments)}"

    return ParsedEmail(
        sender=sender_addr or sender.strip(),
        sender_display_name=display_name.strip(),
        reply_to=reply_to_addr or reply_to.strip(),
        subject=subject.strip(),
        body=body,
        html_body=html_body,
        headers=normalized_headers,
        attachments=parsed_attachments,
        raw_text=body or html_body,
        content_hash=compute_content_hash(canonical),
    )


def _from_email_message(msg, *, raw_text: str, content_hash: str) -> ParsedEmail:
    """Extract fields, bodies, headers, and MIME attachments from an EmailMessage."""
    raw_from = str(msg.get("From", "") or "")
    display_name, sender_addr = parseaddr(raw_from)

    raw_reply_to = str(msg.get("Reply-To", "") or "")
    _, reply_to_addr = parseaddr(raw_reply_to)

    subject = str(msg.get("Subject", "") or "").strip()

    headers: dict[str, str] = {}
    for key, val in msg.items():
        lower_key = key.lower()
        if lower_key in headers:
            headers[lower_key] = f"{headers[lower_key]}; {val}"
        else:
            headers[lower_key] = str(val)

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentInfo] = []
    seen_attachments: set[str] = set()

    if msg.is_multipart():
        for part in msg.walk():
            disposition = str(part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            content_type = part.get_content_type()

            if filename or disposition == "attachment":
                fname = filename or "unnamed_attachment"
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    AttachmentInfo(
                        filename=fname,
                        content_type=content_type,
                        size_bytes=len(payload),
                    )
                )
                seen_attachments.add(fname.lower())
                continue

            if content_type == "text/plain":
                try:
                    plain_parts.append(part.get_content())
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    plain_parts.append(payload.decode("utf-8", errors="replace"))
            elif content_type == "text/html":
                try:
                    html_parts.append(part.get_content())
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    html_parts.append(payload.decode("utf-8", errors="replace"))
    else:
        content_type = msg.get_content_type()
        try:
            content = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")

        if content_type == "text/html":
            html_parts.append(str(content))
        else:
            plain_parts.append(str(content))

    body_text = "\n".join(plain_parts).strip()
    html_text = "\n".join(html_parts).strip()

    # Also detect attachment headers or text-based attachment declarations in plain .txt emails
    for text_att in _extract_text_attachments(raw_text):
        if text_att.filename.lower() not in seen_attachments:
            attachments.append(text_att)
            seen_attachments.add(text_att.filename.lower())

    return ParsedEmail(
        sender=sender_addr or raw_from.strip(),
        sender_display_name=display_name.strip(),
        reply_to=reply_to_addr or raw_reply_to.strip(),
        subject=subject,
        body=body_text,
        html_body=html_text,
        headers=headers,
        attachments=attachments,
        raw_text=raw_text,
        content_hash=content_hash,
    )
