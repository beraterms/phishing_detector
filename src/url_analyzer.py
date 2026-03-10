"""
url_analyzer.py

Email icerisindeki URL'leri analiz eder.
"""

import math
import re
from urllib.parse import urlparse

import requests

from src.domain_reputation import DomainReputation


class URLAnalyzer:

    def __init__(
        self,
        text,
        enable_domain_age=False,
        enable_phishtank=True,
        enable_redirect_check=True,
    ):
        self.text = text
        self.urls = self.extract_urls()
        self.enable_domain_age = enable_domain_age
        self.enable_phishtank = enable_phishtank
        self.enable_redirect_check = enable_redirect_check

        self.brand_list = self.load_brands()
        self.suspicious_domains = self.load_domains()
        self.shorteners = self.load_shorteners()
        self.brand_allowlist = self.load_allowlist()
        self.trusted_infra_domains = [
            "c.gle",
            "gstatic.com",
            "googleusercontent.com",
            "googletagmanager.com",
            "google-analytics.com",
            "akamaized.net",
            "cloudfront.net",
            "w3.org",
        ]

    def extract_urls(self):
        pattern = r"https?://[^\s\"'<>()\]]+"
        raw_urls = re.findall(pattern, self.text)

        cleaned_urls = []
        seen = set()

        for item in raw_urls:
            url = item.strip().rstrip(".,);'\"")
            if not url:
                continue
            if url in seen:
                continue
            seen.add(url)
            cleaned_urls.append(url)

        return cleaned_urls

    def load_brands(self):
        brands = []
        try:
            with open("data/brands.txt", "r", encoding="utf-8") as file:
                for line in file:
                    brand = line.strip().lower()
                    if brand:
                        brands.append(brand)
        except Exception as e:
            print("Brand listesi okunamadi:", e)
        return brands

    def load_domains(self):
        domains = []
        try:
            with open("data/supheli_domains.txt", "r", encoding="utf-8") as file:
                for line in file:
                    domain = line.strip().lower()
                    if domain:
                        domains.append(domain)
        except Exception as e:
            print("Supheli domain listesi okunamadi:", e)
        return domains

    def load_shorteners(self):
        shorteners = []
        try:
            with open("data/url_shorteners.txt", "r", encoding="utf-8") as file:
                for line in file:
                    shortener = line.strip().lower()
                    if shortener:
                        shorteners.append(shortener)
        except Exception as e:
            print("URL shortener listesi okunamadi:", e)
        return shorteners

    def load_allowlist(self):
        allowlist = []
        try:
            with open("data/whitelist.txt", "r", encoding="utf-8") as file:
                for line in file:
                    domain = line.strip().lower()
                    if domain:
                        allowlist.append(domain)
        except Exception:
            pass
        return allowlist

    def normalize_domain(self, parsed_url):
        domain = (parsed_url.hostname or "").lower().strip(".")
        return domain

    def domain_matches(self, candidate, reference):
        if not candidate or not reference:
            return False
        candidate = candidate.lower().strip(".")
        reference = reference.lower().strip(".")
        return candidate == reference or candidate.endswith("." + reference)

    def domain_in_list(self, domain, domain_list):
        for item in domain_list:
            if self.domain_matches(domain, item):
                return True
        return False

    def is_likely_asset_url(self, parsed_url):
        asset_extensions = (
            ".png",
            ".jpg",
            ".jpeg",
            ".gif",
            ".webp",
            ".svg",
            ".ico",
            ".css",
            ".js",
            ".woff",
            ".woff2",
            ".ttf",
        )
        return parsed_url.path.lower().endswith(asset_extensions)

    def calculate_entropy(self, domain):
        if not domain:
            return 0
        probabilities = [float(domain.count(c)) / len(domain) for c in dict.fromkeys(list(domain))]
        return -sum([p * math.log(p) / math.log(2.0) for p in probabilities])

    def check_redirect(self, url):
        score = 0
        findings = []

        try:
            response = requests.get(url, allow_redirects=True, timeout=3)
            redirects = len(response.history)
            if redirects > 3:
                score += 15
                findings.append(f"URL cok fazla redirect iceriyor ({redirects})")
        except Exception:
            pass

        return score, findings

    def detect_brand_spoof(self, domain):
        for brand in self.brand_list:
            if len(brand) < 3:
                continue
            if brand not in domain:
                continue

            matching_allowlist_domains = [entry for entry in self.brand_allowlist if brand in entry]
            if not matching_allowlist_domains:
                continue

            if not any(self.domain_matches(domain, allowlisted) for allowlisted in matching_allowlist_domains):
                return brand

        return None

    def analyze_urls(self):
        total_score = 0
        findings = []
        per_url_scores = []
        suspicious_url_count = 0

        for url in self.urls:
            score, report = self.analyze_single_url(url)
            score = min(score, 100)
            per_url_scores.append(score)
            findings.extend(report)

            if score >= 25:
                suspicious_url_count += 1

        if per_url_scores:
            max_score = max(per_url_scores)
            high_signal_total = sum(value for value in per_url_scores if value >= 25)
            low_signal_total = sum(value for value in per_url_scores if value < 25)

            support_score = high_signal_total - max_score if max_score >= 25 else high_signal_total

            total_score = (
                max_score
                + (0.40 * support_score)
                + (0.08 * low_signal_total)
            )

        if suspicious_url_count == 2:
            total_score += 5
        elif suspicious_url_count >= 3:
            total_score += 10

        if len(self.urls) > 8 and suspicious_url_count >= 2:
            total_score += 5
            findings.append(
                f"Cok sayida supheli URL bulundu ({suspicious_url_count} / {len(self.urls)})"
            )

        total_score = min(100, round(total_score))
        return total_score, findings

    def analyze_single_url(self, url):
        score = 0
        report = []

        parsed = urlparse(url)
        domain = self.normalize_domain(parsed)

        if not domain:
            return 0, [f"URL domaini parse edilemedi: {url}"]

        if self.domain_in_list(domain, self.brand_allowlist):
            report.append(f"Guvenilir domain allowlist icinde: {domain}")
            return 0, report

        trusted_infra = self.domain_in_list(domain, self.trusted_infra_domains)
        likely_asset_url = self.is_likely_asset_url(parsed)

        is_reference_url = domain.endswith("w3.org") and ("/tr/" in parsed.path.lower() or "/1999/xhtml" in parsed.path.lower())

        if parsed.scheme == "http" and not is_reference_url:
            score += 10
            report.append(f"HTTPS kullanilmayan baglanti tespit edildi: {url}")

        if re.search(r"\d+\.\d+\.\d+\.\d+", domain):
            score += 30
            report.append(f"IP adresi kullanilan URL tespit edildi: {url}")

        for suspicious in self.suspicious_domains:
            if domain.endswith(suspicious):
                score += 25
                report.append(f"Supheli domain uzantisi bulundu: {domain}")
                break

        if len(url) > 120 and not trusted_infra and not likely_asset_url:
            score += 12
            report.append(f"Asiri uzun URL tespit edildi: {url}")

        if url.count("-") > 4 and not trusted_infra and not likely_asset_url:
            score += 10
            report.append(f"URL icinde cok fazla '-' karakteri bulundu: {url}")

        spoofed_brand = self.detect_brand_spoof(domain)
        if spoofed_brand:
            score += 35
            report.append(f"Marka taklidi supheli domain tespit edildi ({spoofed_brand}): {domain}")

        parts = domain.split(".")
        if len(parts) > 4 and not trusted_infra:
            score += 12
            report.append(f"Cok fazla subdomain iceren URL tespit edildi: {domain}")

        if "@" in url:
            score += 30
            report.append(f"URL icinde '@' karakteri bulundu: {url}")

        numbers = sum(c.isdigit() for c in domain)
        if numbers > 6 and not trusted_infra:
            score += 10
            report.append(f"Domain icinde asiri sayi kullanimi tespit edildi: {domain}")

        if "xn--" in domain:
            score += 35
            report.append(f"Punycode domain tespit edildi (IDN spoofing olabilir): {domain}")

        if self.domain_in_list(domain, self.shorteners) and not trusted_infra:
            score += 25
            report.append(f"URL shortener kullanilmis: {domain}")

        entropy = self.calculate_entropy(domain)
        if entropy > 4.2 and not trusted_infra:
            score += 15
            report.append(f"Domain entropy yuksek ({entropy:.2f})")

        should_run_network_checks = not trusted_infra and not likely_asset_url

        if self.enable_redirect_check and should_run_network_checks:
            redirect_score, redirect_findings = self.check_redirect(url)
            score += redirect_score
            report.extend(redirect_findings)

        pre_reputation_score = score
        reputation = DomainReputation(url)

        if self.enable_domain_age and should_run_network_checks:
            age_score, age_findings = reputation.check_domain_age()
            if pre_reputation_score < 20:
                age_score = round(age_score * 0.4)
            elif pre_reputation_score < 40:
                age_score = round(age_score * 0.7)
            score += age_score
            report.extend(age_findings)

        if self.enable_phishtank and should_run_network_checks:
            phish_score, phish_findings = reputation.check_phishtank()
            score += phish_score
            report.extend(phish_findings)

        score = min(score, 100)
        return score, report
