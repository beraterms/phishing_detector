"""
text_analyzer.py

Email metni icerigini analiz eder.
"""

import re


class TextAnalyzer:

    def __init__(self, text):
        self.text = text
        self.text_lower = text.lower()

        self.visible_text = self.strip_html(self.text)
        self.visible_text_lower = self.visible_text.lower()

        self.words = re.findall(r"\b\w+\b", self.visible_text_lower)
        self.keyword_list = self.load_keywords()

    def load_keywords(self):
        keywords = []

        try:
            with open("data/keywords.txt", "r", encoding="utf-8") as file:
                for line in file:
                    word = line.strip().lower()
                    if word:
                        keywords.append(word)
        except Exception as e:
            print("Keyword dosyasi okunamadi:", e)

        return keywords

    def strip_html(self, text):
        cleaned = re.sub(r"<style[^>]*>.*?</style>", " ", text, flags=re.IGNORECASE | re.DOTALL)
        cleaned = re.sub(r"<script[^>]*>.*?</script>", " ", cleaned, flags=re.IGNORECASE | re.DOTALL)
        cleaned = re.sub(r"<[^>]+>", " ", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        return cleaned

    def detect_link_mismatch(self):
        score = 0
        findings = []

        pattern = r'<a\s+[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>'
        matches = re.findall(pattern, self.text, re.IGNORECASE | re.DOTALL)

        for real_url, visible_text in matches:
            plain_visible = self.strip_html(visible_text).strip()

            if "http" in plain_visible.lower():
                if plain_visible not in real_url:
                    score += 45
                    findings.append(
                        f"Gizli link tespit edildi: gorunen {plain_visible} -> gercek {real_url}"
                    )

        return score, findings

    def analyze(self):
        score = 0
        findings = []

        keyword_score = 0
        weak_keywords = {
            "account", "security", "verification", "verify", "update", "confirm",
            "now", "secure", "alert", "warning", "identity", "login", "password"
        }
        has_embedded_url = bool(re.search(r"https?://", self.text_lower))

        for keyword in self.keyword_list:
            count = self.words.count(keyword)
            if count <= 0:
                continue

            if keyword in weak_keywords:
                point = min(count, 2) * 1
                # Zayif kelimeler tek basina yuksek risk olusturmasin
                if not has_embedded_url and count == 1:
                    point = 0
            else:
                point = min(count, 3) * 3

            if point > 0:
                keyword_score += point
                findings.append(f"Supheli kelime tespit edildi: {keyword} ({count} kez)")

        score += min(keyword_score, 25)

        exclamation_count = self.visible_text.count("!")
        if exclamation_count >= 5:
            score += 8
            findings.append(f"Asiri unlem kullanimi tespit edildi ({exclamation_count} adet)")

        letters = [c for c in self.visible_text if c.isalpha()]
        uppercase_count = sum(1 for c in letters if c.isupper())
        uppercase_ratio = (uppercase_count / len(letters)) if letters else 0

        if len(letters) >= 40 and uppercase_ratio > 0.35:
            score += 10
            findings.append("Asiri buyuk harf kullanimi tespit edildi")

        emails = re.findall(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", self.visible_text)
        if len(emails) > 3:
            score += 8
            findings.append(f"Birden fazla e-posta adresi bulundu ({len(emails)} adet)")

        suspicious_phrases = [
            "click here",
            "verify your account",
            "update your account",
            "confirm your identity",
            "reset your password",
            "buraya tiklayin",
            "hesabinizi dogrulayin",
            "hesabiniz askiya alinacak",
            "sifrenizi guncelleyin",
            "hesabinizi guncelleyin",
        ]

        phrase_score = 0
        for phrase in suspicious_phrases:
            if phrase in self.visible_text_lower:
                phrase_score += 12
                findings.append(f"Supheli ifade tespit edildi: '{phrase}'")

        score += min(phrase_score, 30)

        if "<form" in self.text_lower:
            score += 30
            findings.append("Email icinde HTML form yapisi tespit edildi")

        link_score, link_findings = self.detect_link_mismatch()
        score += link_score
        findings.extend(link_findings)

        score = min(score, 100)
        return score, findings
