# Phishing Detector (Turkce Rehber)

Bu proje `.eml` dosyalarini ve e-posta icerigini kural tabanli olarak analiz eden bir arac.

Amac net: mesaji inceleyip risk skorunu vermek ve bu skorun neden ciktigini acik gostermek.

## Ne Yapar?

- `.eml` dosyalarini parse eder (bozuk mailler icin fallback parse var)
- 3 katmanda analiz yapar:
  - URL analizi
  - Metin/icerik analizi
  - Header analizi
- Agirlikli skor uretir ve siniflandirir
- Siniflar: `SAFE`, `SPAM`, `SUSPICIOUS`, `PHISHING`
- Tkinter GUI ile kullanilir

## Profil Mantigi

Iki profil var:

- `balanced`
  - Daha temkinli
  - False positive azaltmak icin daha uygun
- `strict`
  - Daha agresif
  - Kacirmalari azaltmak icin daha uygun

Profil secimi GUI uzerinden yapilabilir.
Koddan kullanirken `profile="balanced"` veya `profile="strict"` gonderebilirsin.

## Skorlama Mantigi

Toplam skor dagilimi:

- URL: `0.50`
- Text: `0.30`
- Header: `0.20`

Son karar profile gore verilir.
Ayrica phishing skorundan bagimsiz bir `SPAM` skoru da calisir.

## Proje Yapisi

```text
phishing_detector/
  main.py
  README.md
  README_TR.md
  requirements.txt
  data/
    brands.txt
    keywords.txt
    supheli_domains.txt
    url_shorteners.txt
    whitelist.txt
  src/
    __init__.py
    domain_reputation.py
    email_parser.py
    gui.py
    header_analyzer.py
    phishing_detector.py
    text_analyzer.py
    url_analyzer.py
```

## Kurulum

```bash
pip install -r requirements.txt
```

## GUI ile Calistirma

```bash
python main.py
```

GUI akisi:

1. Profil sec (`balanced` veya `strict`)
2. Header/body gir veya `.eml` yukle
3. Analizi calistir
4. Skor ve bulgulari incele

## Koddan Kullanim

```python
from src.phishing_detector import PhishingDetector

result = PhishingDetector(email_text, header_text, profile="balanced").analyze()
print(result["classification"], result["score"])
```

## Notlar

- Bu sistem ML modeli degil; okunabilir bir kural motoru.
- Profil secimi sonucu ciddi sekilde etkiler.

## Sinirlar

- Reputation kontrolleri internet/dis servislere baglidir.
- Kural tabanli sistem yeni teknikleri kacirabilir.
- Farkli datasetler icin farkli ayar gerekebilir.

## Yazar

Berat Ermis
