# APK Guardian

An open-source Android APK security report analyzer that helps developers understand MobSF scan findings through a clean, filterable interface.

## Features

- Upload MobSF JSON reports (up to 20 MB).
- Extract nested findings from common MobSF JSON structures.
- Normalize severity labels and show a scan overview.
- Filter findings by severity and search title, description, and location.
- Export filtered findings as CSV or HTML.
- View the original JSON for verification.
- Run automated unit tests with GitHub Actions.

## What it does — and does not do

APK Guardian analyzes an **existing MobSF JSON report**. It does not upload or execute APKs, run MobSF scans, or perform dynamic testing. A missing or unrecognized finding is not proof that an app is secure. Validate important results against the original MobSF report and conduct authorized security testing.

## Run locally

```bash
git clone https://github.com/saraswatimata2025-creator/apk-guardian.git
cd apk-guardian
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
streamlit run app.py
```

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Privacy

The app parses uploaded JSON in its Streamlit session and does not intentionally persist reports. If hosted, review the provider's data-retention and access policies before uploading confidential reports. Never commit APKs, private scan reports, credentials, or API tokens.

## Contributing

Bug reports, improvements, and pull requests are welcome. Include a small sanitized JSON fixture and a regression test when fixing parser behavior.

## License

MIT
