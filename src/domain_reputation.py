"""
domain_reputation.py

Domain guvenilirligi kontrol moduludur.
"""

from datetime import datetime

import requests
import tldextract
import whois


class DomainReputation:
    """
    Domain guvenilirligi ve phishing veritabani kontrollerini yapar.
    """

    whois_cache = {}
    phishtank_cache = {}

    def __init__(self, url):
        self.url = url

        extracted = tldextract.extract(url)
        if extracted.suffix:
            self.domain = f"{extracted.domain}.{extracted.suffix}"
        else:
            self.domain = extracted.domain

    def check_domain_age(self):
        score = 0
        findings = []

        if self.domain in DomainReputation.whois_cache:
            return DomainReputation.whois_cache[self.domain]

        try:
            domain_info = whois.whois(self.domain)
            creation_date = domain_info.creation_date

            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            if creation_date:
                age_days = (datetime.now() - creation_date).days

                if age_days < 30:
                    score += 60
                    findings.append(f"Domain cok yeni olusturulmus ({age_days} gun)")
                elif age_days < 180:
                    score += 30
                    findings.append(f"Domain yeni sayilabilir ({age_days} gun)")
                else:
                    findings.append(f"Domain yasi normal ({age_days} gun)")
            else:
                findings.append("WHOIS kaydinda creation date bulunamadi")

        except Exception:
            findings.append("WHOIS bilgisi alinamadi")

        result = (score, findings)
        DomainReputation.whois_cache[self.domain] = result
        return result

    def check_phishtank(self):
        score = 0
        findings = []

        if self.url in DomainReputation.phishtank_cache:
            return DomainReputation.phishtank_cache[self.url]

        try:
            endpoint = "https://checkurl.phishtank.com/checkurl/"
            payload = {
                "url": self.url,
                "format": "json",
            }

            response = requests.post(endpoint, data=payload, timeout=4)
            data = response.json()
            results = data.get("results", {})

            if results.get("in_database") and results.get("valid"):
                score += 100
                findings.append("URL PhishTank veritabaninda phishing olarak isaretlenmis")
            elif results.get("in_database"):
                findings.append("URL PhishTank veritabaninda bulundu ancak aktif/valid degil")

        except Exception:
            pass

        result = (score, findings)
        DomainReputation.phishtank_cache[self.url] = result
        return result
