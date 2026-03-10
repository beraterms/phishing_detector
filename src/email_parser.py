"""
email_parser.py

.eml dosyalarini okuyup header ve body iceriklerini ayirir.
"""

from email import policy
from email.parser import BytesParser


class EmailParser:

    def __init__(self, file_path):
        self.file_path = file_path
        self.message = None
        self.raw_bytes = b""
        self.raw_text = ""

    def decode_raw_bytes(self, raw_bytes):
        for enc in ("utf-8", "cp1252", "latin-1"):
            try:
                return raw_bytes.decode(enc)
            except Exception:
                continue
        return raw_bytes.decode("utf-8", errors="replace")

    def split_raw_header_body(self):
        text = self.raw_text
        if "\r\n\r\n" in text:
            return text.split("\r\n\r\n", 1)
        if "\n\n" in text:
            return text.split("\n\n", 1)
        return text, ""

    def parse_email(self):
        with open(self.file_path, "rb") as file:
            self.raw_bytes = file.read()

        self.raw_text = self.decode_raw_bytes(self.raw_bytes)
        self.message = BytesParser(policy=policy.default).parsebytes(self.raw_bytes)

    def get_headers(self):
        if self.message is None:
            return ""

        headers = []
        for key, value in self.message.items():
            headers.append(f"{key}: {value}")

        header_text = "\n".join(headers).strip()
        if header_text:
            return header_text

        raw_header, _ = self.split_raw_header_body()
        raw_lines = []
        for line in raw_header.splitlines():
            if ":" in line:
                raw_lines.append(line.strip())

        return "\n".join(raw_lines).strip()

    def get_text_part(self, part):
        try:
            text = part.get_content()
            if text is not None:
                return str(text)
        except Exception:
            pass

        try:
            raw = part.get_payload(decode=True)
            if not raw:
                return ""

            charset = part.get_content_charset() or "utf-8"
            return raw.decode(charset, errors="replace")
        except Exception:
            return ""

    def get_body(self):
        if self.message is None:
            return ""

        if not self.message.is_multipart():
            body = self.get_text_part(self.message)
            if body.strip():
                return body

            _, raw_body = self.split_raw_header_body()
            return raw_body

        plain_parts = []
        html_parts = []

        for part in self.message.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition", "")).lower()

            if "attachment" in content_disposition:
                continue

            if content_type == "text/plain":
                plain_text = self.get_text_part(part).strip()
                if plain_text:
                    plain_parts.append(plain_text)

            elif content_type == "text/html":
                html_text = self.get_text_part(part).strip()
                if html_text:
                    html_parts.append(html_text)

        if plain_parts and html_parts:
            return "\n\n".join(plain_parts + html_parts)

        if plain_parts:
            return "\n\n".join(plain_parts)

        if html_parts:
            return "\n\n".join(html_parts)

        _, raw_body = self.split_raw_header_body()
        return raw_body
