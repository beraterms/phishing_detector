# Phishing Detector

A practical rule-based email triage tool for `.eml` files and raw email text.

The goal is simple: inspect a message, score its risk, and clearly show *why* it got that score.

## What It Does

- Parses `.eml` files (with malformed-email fallback parsing)
- Runs three analysis layers:
  - URL analysis
  - Text/content analysis
  - Header analysis
- Produces a weighted risk score and class label
- Supports `SAFE`, `SPAM`, `SUSPICIOUS`, `PHISHING`
- Includes a Tkinter GUI

## Profiles

Two profiles are available:

- `balanced`
  - More conservative
  - Better when you want fewer false alarms
- `strict`
  - More aggressive
  - Better when you want fewer missed threats

You can select profile in the GUI.
If you use the detector in code, pass `profile="balanced"` or `profile="strict"`.

## Classification Model

Weighted score:

- URL: `0.50`
- Text: `0.30`
- Header: `0.20`

Final class decision is profile-based.
Spam scoring also runs in parallel so low-phishing but unwanted messages can be labeled `SPAM`.

## Project Structure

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

## Installation

```bash
pip install -r requirements.txt
```

## Run GUI

```bash
python main.py
```

GUI flow:

1. Select profile (`balanced` or `strict`)
2. Paste header/body or load `.eml`
3. Run analysis
4. Review score, class, and findings

## Programmatic Usage

```python
from src.phishing_detector import PhishingDetector

result = PhishingDetector(email_text, header_text, profile="balanced").analyze()
print(result["classification"], result["score"])
```

## Notes

- This is a transparent rules engine, not an ML model.
- Profile choice strongly affects behavior.

## Limitations

- External reputation checks depend on network and third-party services.
- Rule-based logic can miss novel attack styles.
- Different datasets can require different tuning.

## Author

Berat Ermis
