"""
phishing_detector.py

URL, text ve header analizlerini birlestirerek toplam phishing risk skorunu hesaplar.
"""

import re

from src.header_analyzer import HeaderAnalyzer
from src.text_analyzer import TextAnalyzer
from src.url_analyzer import URLAnalyzer


PROFILE_CONFIGS = {
    "balanced": {
        "weights": {"url": 0.50, "text": 0.30, "header": 0.20},
        "classification": {
            "phishing": 55,
            "suspicious": 25,
            "spam_otp": 45,
            "spam_keyword": 55,
            "spam_global": 65,
        },
        "calibration": {
            "auth_floor": 12,
            "auth_trigger_url": 20,
            "auth_trigger_text": 20,
            "auth_trigger_spam": 45,
            "spam_floor": 20,
            "spam_floor_trigger": 65,
        },
        "spam": {
            "promo": 8,
            "list_unsubscribe": 12,
            "no_reply": 3,
            "otp": 35,
            "otp_lowrisk_bonus": 15,
            "keyword_unit": 10,
            "keyword_cap": 45,
            "critical_bonus": 30,
            "keyword_with_text_bonus": 10,
            "http_url_bonus": 8,
        },
    },
    "strict": {
        "weights": {"url": 0.50, "text": 0.30, "header": 0.20},
        "classification": {
            "phishing": 50,
            "suspicious": 15,
            "spam_otp": 35,
            "spam_keyword": 40,
            "spam_global": 50,
        },
        "calibration": {
            "auth_floor": 15,
            "auth_trigger_url": 12,
            "auth_trigger_text": 12,
            "auth_trigger_spam": 25,
            "spam_floor": 18,
            "spam_floor_trigger": 35,
        },
        "spam": {
            "promo": 12,
            "list_unsubscribe": 15,
            "no_reply": 6,
            "otp": 40,
            "otp_lowrisk_bonus": 18,
            "keyword_unit": 12,
            "keyword_cap": 55,
            "critical_bonus": 35,
            "keyword_with_text_bonus": 12,
            "http_url_bonus": 10,
        },
    },
}


class PhishingDetector:

    def __init__(
        self,
        email_text,
        header_text="",
        enable_domain_age=False,
        enable_phishtank=True,
        enable_redirect_check=False,
        profile="balanced",
    ):
        self.email_text = email_text
        self.header_text = header_text
        self.enable_domain_age = enable_domain_age
        self.enable_phishtank = enable_phishtank
        self.enable_redirect_check = enable_redirect_check

        normalized_profile = (profile or "balanced").strip().lower()
        self.profile = normalized_profile if normalized_profile in PROFILE_CONFIGS else "balanced"
        self.config = PROFILE_CONFIGS[self.profile]

        self.total_score = 0
        self.findings = []

        self.url_score = 0
        self.text_score = 0
        self.header_score = 0
        self.spam_score = 0
        self.has_otp_signal = False
        self.has_spam_keyword_signal = False

    @staticmethod
    def available_profiles():
        return sorted(PROFILE_CONFIGS.keys())

    def clamp_score(self, value):
        return max(0, min(100, round(value)))

    def calibrate_final_score(self, weighted_score, findings):
        score = self.clamp_score(weighted_score)
        calibration = self.config["calibration"]

        phishtank_hit = any("phishtank" in item.lower() and "phishing" in item.lower() for item in findings)
        if phishtank_hit:
            return max(score, 95)

        strong_url_signal = self.url_score >= 85
        strong_text_or_header = self.text_score >= 45 or self.header_score >= 45
        if strong_url_signal and strong_text_or_header:
            score = max(score, 88)

        multi_signal_attack = self.url_score >= 70 and self.text_score >= 50 and self.header_score >= 60
        if multi_signal_attack:
            score = max(score, 92)

        text_header_attack = self.text_score >= 60 and self.header_score >= 70
        if text_header_attack:
            score = max(score, 85)

        auth_missing = any("authentication bilgisi bulunamadi" in item.lower() for item in findings)
        if auth_missing and (
            self.url_score >= calibration["auth_trigger_url"]
            or self.text_score >= calibration["auth_trigger_text"]
            or self.spam_score >= calibration["auth_trigger_spam"]
        ):
            score = max(score, calibration["auth_floor"])

        if self.has_spam_keyword_signal and self.spam_score >= calibration["spam_floor_trigger"]:
            score = max(score, calibration["spam_floor"])

        return self.clamp_score(score)

    def analyze_spam_signals(self):
        score = 0
        findings = []
        spam_cfg = self.config["spam"]

        body_lower = self.email_text.lower()
        header_lower = self.header_text.lower()

        otp_patterns = [
            "verification code",
            "one-time code",
            "one time code",
            "otp",
            "security code",
            "dogrulama kodu",
            "tek kullanimlik kod",
        ]
        promo_patterns = [
            "unsubscribe",
            "special offer",
            "discount",
            "kampanya",
            "firsat",
            "indirim",
        ]
        spam_keywords = [
            "viagra",
            "cialis",
            "levitra",
            "pharmacy",
            "pills",
            "loan",
            "casino",
            "lottery",
            "winner",
            "inheritance",
            "debt",
            "earn money",
            "work from home",
            "adult",
            "xxx",
        ]
        critical_spam_keywords = ["viagra", "cialis", "levitra", "pharmacy"]

        otp_detected = any(pattern in body_lower for pattern in otp_patterns)
        promo_detected = any(pattern in body_lower for pattern in promo_patterns)

        spam_keyword_hits = sum(1 for keyword in spam_keywords if keyword in body_lower)
        critical_hits = sum(1 for keyword in critical_spam_keywords if keyword in body_lower)

        self.has_otp_signal = otp_detected
        self.has_spam_keyword_signal = spam_keyword_hits > 0

        if otp_detected:
            score += spam_cfg["otp"]
            findings.append("OTP / verification code temali mesaj tespit edildi")

        if promo_detected:
            score += spam_cfg["promo"]
            findings.append("Promosyon veya bulten icerigi tespit edildi")

        if spam_keyword_hits > 0:
            score += min(spam_cfg["keyword_cap"], spam_keyword_hits * spam_cfg["keyword_unit"])
            findings.append(f"Spam anahtar kelimeleri tespit edildi ({spam_keyword_hits} adet)")

        if critical_hits > 0:
            score += spam_cfg["critical_bonus"]
            findings.append("Kritik spam imzasi tespit edildi")

        if "list-unsubscribe" in header_lower or "precedence: bulk" in header_lower:
            score += spam_cfg["list_unsubscribe"]
            findings.append("Bulk/bulten tipi header izleri bulundu")

        if re.search(r"\bno-?reply@", self.header_text, flags=re.IGNORECASE):
            score += spam_cfg["no_reply"]
            findings.append("No-reply gonderici tespit edildi")

        if otp_detected and self.url_score <= 10 and self.header_score <= 25:
            score += spam_cfg["otp_lowrisk_bonus"]
            findings.append("Dusuk phishing riski ile birlikte istenmeyen OTP maili olasiligi")

        if self.text_score >= 10 and self.has_spam_keyword_signal:
            score += spam_cfg["keyword_with_text_bonus"]

        if self.url_score >= 12 and "http://" in body_lower:
            score += spam_cfg["http_url_bonus"]

        return self.clamp_score(score), findings

    def analyze(self):
        self.total_score = 0
        self.findings = []

        self.url_score = 0
        self.text_score = 0
        self.header_score = 0
        self.spam_score = 0
        self.has_otp_signal = False
        self.has_spam_keyword_signal = False

        url_analyzer = URLAnalyzer(
            self.email_text,
            enable_domain_age=self.enable_domain_age,
            enable_phishtank=self.enable_phishtank,
            enable_redirect_check=self.enable_redirect_check,
        )
        url_score, url_findings = url_analyzer.analyze_urls()
        self.url_score = self.clamp_score(url_score)
        self.findings.extend(url_findings)

        if not url_analyzer.urls:
            self.findings.append("Email icerisinde URL bulunamadi")

        text_analyzer = TextAnalyzer(self.email_text)
        text_score, text_findings = text_analyzer.analyze()
        self.text_score = self.clamp_score(text_score)
        self.findings.extend(text_findings)

        if self.header_text.strip():
            header_analyzer = HeaderAnalyzer(self.header_text)
            header_score, header_findings = header_analyzer.analyze()
            self.header_score = self.clamp_score(header_score)
            self.findings.extend(header_findings)
        else:
            self.findings.append("Header bilgisi girilmedi")

        self.spam_score, spam_findings = self.analyze_spam_signals()
        self.findings.extend(spam_findings)

        weights = self.config["weights"]
        weighted_score = (
            (self.url_score * weights["url"])
            + (self.text_score * weights["text"])
            + (self.header_score * weights["header"])
        )
        self.total_score = self.calibrate_final_score(weighted_score, self.findings)

        classification = self.classify_email()

        return {
            "score": self.total_score,
            "classification": classification,
            "url_score": self.url_score,
            "text_score": self.text_score,
            "header_score": self.header_score,
            "spam_score": self.spam_score,
            "profile": self.profile,
            "findings": self.findings,
        }

    def classify_email(self):
        cls_cfg = self.config["classification"]

        if self.total_score >= cls_cfg["phishing"]:
            return "PHISHING"
        if self.total_score >= cls_cfg["suspicious"]:
            return "SUSPICIOUS"

        if self.has_otp_signal and self.spam_score >= cls_cfg["spam_otp"]:
            return "SPAM"
        if self.has_spam_keyword_signal and self.spam_score >= cls_cfg["spam_keyword"]:
            return "SPAM"
        if self.spam_score >= cls_cfg["spam_global"]:
            return "SPAM"

        return "SAFE"

    def get_summary_text(self, result):
        lines = []

        lines.append("=== ANALIZ SONUCU ===")
        lines.append(f"Profil: {result.get('profile', self.profile)}")
        lines.append(f"Toplam Risk Skoru: {result['score']}")
        lines.append(f"Siniflandirma: {result['classification']}")
        lines.append("")

        lines.append("Risk Dagilimi:")
        lines.append(f"URL Risk Skoru   : {result['url_score']}")
        lines.append(f"Text Risk Skoru  : {result['text_score']}")
        lines.append(f"Header Risk Skoru: {result['header_score']}")
        lines.append(f"Spam Skoru       : {result.get('spam_score', 0)}")
        lines.append("")

        if result["findings"]:
            lines.append("Bulgular:")
            for item in result["findings"]:
                lines.append(f"- {item}")
        else:
            lines.append("Herhangi bir supheli bulgu tespit edilmedi.")

        return "\n".join(lines)
