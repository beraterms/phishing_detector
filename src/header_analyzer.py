"""
header_analyzer.py

Email header analizi yapan modul.
"""

import re


class HeaderAnalyzer:

    def __init__(self, header_text):
        self.header_text = header_text
        self.header = header_text.lower()

    def extract_domain(self, header_field):
        pattern = rf"^{re.escape(header_field)}.*?@([a-z0-9.-]+)"
        match = re.search(pattern, self.header, re.MULTILINE)
        if match:
            return match.group(1).strip(".")
        return None

    def extract_ips(self):
        ip_pattern = r"\[(\d+\.\d+\.\d+\.\d+)\]"
        return re.findall(ip_pattern, self.header_text)

    def analyze_authentication(self):
        score = 0
        findings = []

        if "spf=fail" in self.header:
            score += 35
            findings.append("SPF dogrulamasi basarisiz")
        if "dkim=fail" in self.header or "dkim=none" in self.header:
            score += 30
            findings.append("DKIM imzasi gecersiz veya bulunamadi")
        if "dmarc=fail" in self.header:
            score += 40
            findings.append("DMARC dogrulamasi basarisiz")

        if "spf=pass" in self.header:
            score -= 8
            findings.append("SPF dogrulamasi basarili")
        if "dkim=pass" in self.header:
            score -= 8
            findings.append("DKIM dogrulamasi basarili")
        if "dmarc=pass" in self.header:
            score -= 10
            findings.append("DMARC dogrulamasi basarili")

        if "spf=" not in self.header and "dkim=" not in self.header and "dmarc=" not in self.header:
            score += 8
            findings.append("Authentication bilgisi bulunamadi")

        return score, findings

    def analyze_private_ip(self):
        score = 0
        findings = []

        private_ip_regex = re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
        )

        for line in self.header_text.splitlines():
            if "received:" in line.lower() and private_ip_regex.search(line):
                score += 10
                findings.append("Private IP uzerinden mail iletimi tespit edildi")
                break

        return score, findings

    def analyze_mail_hops(self):
        score = 0
        findings = []

        received_headers = re.findall(r"received:", self.header)
        if len(received_headers) > 10:
            score += 15
            findings.append(f"Cok fazla mail hop tespit edildi ({len(received_headers)})")

        return score, findings

    def analyze_ip_anomaly(self):
        score = 0
        findings = []

        unique_ips = set(self.extract_ips())
        if len(unique_ips) > 8:
            score += 15
            findings.append(f"Cok fazla farkli mail server IP tespit edildi ({len(unique_ips)})")

        return score, findings

    def analyze_suspicious_tld(self):
        score = 0
        findings = []

        suspicious_tlds = [".ru", ".xyz", ".top", ".club", ".online"]
        for tld in suspicious_tlds:
            if re.search(rf"[a-z0-9.-]+{re.escape(tld)}\b", self.header):
                score += 12
                findings.append(f"Supheli mail server TLD tespit edildi ({tld})")

        return score, findings

    def analyze_tls(self):
        findings = []
        if "tls1_3" in self.header or "tls1.3" in self.header:
            findings.append("TLS 1.3 ile guvenli iletim tespit edildi")
        elif "tls1_2" in self.header or "tls1.2" in self.header:
            findings.append("TLS 1.2 ile guvenli iletim tespit edildi")
        return 0, findings

    def analyze_display_name_spoof(self, from_domain):
        score = 0
        findings = []

        if not from_domain:
            return score, findings

        from_line_match = re.search(r"^from:\s*(.+)$", self.header, re.MULTILINE)
        if not from_line_match:
            return score, findings

        from_line = from_line_match.group(1)
        display_match = re.match(r"\"?([^\"<]+)\"?\s*<", from_line)
        if not display_match:
            return score, findings

        display_name = display_match.group(1).strip().lower()
        if "@" not in display_name:
            return score, findings

        name_domain_match = re.search(r"@([a-z0-9.-]+)", display_name)
        if name_domain_match:
            display_domain = name_domain_match.group(1).strip(".")
            if display_domain != from_domain:
                score += 20
                findings.append(f"Display name domaini farkli ({display_domain})")

        return score, findings

    def analyze(self):
        score = 0
        findings = []

        from_domain = self.extract_domain("from:")
        return_domain = self.extract_domain("return-path:")
        reply_domain = self.extract_domain("reply-to:")

        if from_domain and return_domain and from_domain != return_domain:
            score += 15
            findings.append(f"From ve Return-Path domainleri uyusmuyor ({from_domain} / {return_domain})")

        if reply_domain and from_domain and reply_domain != from_domain:
            score += 12
            findings.append(f"Reply-To domaini farkli ({reply_domain})")

        spoof_score, spoof_findings = self.analyze_display_name_spoof(from_domain)
        score += spoof_score
        findings.extend(spoof_findings)

        suspicious_servers = ["tempmail", "guerrillamail", "mailinator", "10minutemail"]
        for server in suspicious_servers:
            if server in self.header:
                score += 15
                findings.append(f"Supheli mail server tespit edildi ({server})")

        auth_score, auth_findings = self.analyze_authentication()
        score += auth_score
        findings.extend(auth_findings)

        private_score, private_findings = self.analyze_private_ip()
        score += private_score
        findings.extend(private_findings)

        hop_score, hop_findings = self.analyze_mail_hops()
        score += hop_score
        findings.extend(hop_findings)

        ip_score, ip_findings = self.analyze_ip_anomaly()
        score += ip_score
        findings.extend(ip_findings)

        tld_score, tld_findings = self.analyze_suspicious_tld()
        score += tld_score
        findings.extend(tld_findings)

        tls_score, tls_findings = self.analyze_tls()
        score += tls_score
        findings.extend(tls_findings)

        score = max(0, min(100, score))
        return score, findings
