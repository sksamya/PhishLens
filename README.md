# PhishLens

PhishLens is a Chromium Manifest V3 phishing-protection prototype. It combines a MobileBERT webpage classifier with browser-side URL heuristics, form checks, behavioral signals, and selected visual-related heuristics. The extension can warn about a suspicious page and assess a sensitive form before submission.

## How PhishLens relates to PhishLang

Roy and Nilizadeh's [PhishLang](https://www.ndss-symposium.org/ndss-paper/phishlang-a-real-time-fully-client-side-phishing-detection-framework-using-mobilebert/) uses MobileBERT to classify webpage source content. Their 2026 paper describes a Chromium-based extension backed by a model service running locally, and evaluates the system against 16 categories of webpage manipulation. PhishLang's main classifier is based on page source content rather than screenshot or visual-similarity analysis.

PhishLens builds on a similar content-classification idea and adds browser-side checks for URL and hostname patterns, sensitive form fields, form destinations, and changes observed while a page is open. It combines these findings with model and behavioral evidence in a risk engine. It also includes QR-code detection, overlay/clickjacking heuristics, and image-metadata checks for possible brand impersonation. These are selected visual-related checks; PhishLens does not implement a general computer-vision model that classifies a page from its screenshot.

The extension talks to a Python service on `localhost` (ports 5000 and 5024). The service receives a URL, fetches that page's HTML, checks for access challenges, and runs MobileBERT on a parsed text representation. If that service is unavailable, the extension has URL-based heuristic fallback checks. Therefore, the complete system is not a standalone in-extension model: its model inference uses a local backend, which makes an outbound request to fetch the target page.

## Architecture

- **Python backend (`app.py`)** loads the local MobileBERT model, fetches page HTML for submitted URLs, checks for CAPTCHA/access-denied interstitials, and returns a classification or an `unverified` result.
- **Content script (`PhishLens/phishlang_clientside_app/extension_unpacked/src/content-script.js`)** observes page structure and interactions, classifies sensitive fields without reading their values, checks form destinations, and intercepts sensitive form submissions for risk evaluation.
- **Visual-related detectors (`.../src/detectors/visual-threat-detector.js`)** check QR codes, possible deceptive overlays, and accessible image metadata. They do not upload page images for remote vision analysis.
- **Service worker (`.../src/service-worker.js`)** communicates with the local backend, applies URL/domain heuristics when needed, handles browser navigation and request observations, and coordinates warnings and blocking actions.
- **Risk engine (`.../src/risk-engine.js`)** deduplicates typed evidence, considers signals within a time window, and maps combined evidence to `LOW`, `MEDIUM`, `HIGH`, or `UNVERIFIED` outcomes.
- **Popup and warning pages (`.../src/popup.js`, `.../public/phishing.html`)** show status, reasons, and user actions.

## Implementation flow

1. **Start a page assessment.** The MV3 service worker receives a navigation or URL-check event. It sends the URL to the local Python service. The backend fetches the page HTML, detects a limited set of access challenges, parses page content, and runs MobileBERT. When the service cannot be reached, the extension can use its local URL heuristics.
2. **Inspect page behavior.** The content script monitors relevant DOM changes and user interactions. It checks fields and form metadata such as input type, labels, `autocomplete`, form action, and method. It does not need to read typed values to identify common password, email, OTP, phone, or payment fields.
3. **Collect additional indicators.** Browser-side checks can report suspicious URL patterns, cross-origin form destinations, changed form actions, redirect/request context, QR destinations, overlays, and image metadata that may suggest impersonation. A cross-origin form or an image mentioning a brand is a signal to assess, not proof by itself.
4. **Combine evidence.** The service worker passes model output and behavioral evidence to the risk engine. The engine removes duplicate signals and combines active evidence to decide whether the page/form is low risk, suspicious, high risk, or unverified.
5. **Intervene before a sensitive submission.** The content script rechecks a form when the user submits it and requests an assessment. It can pause the submission while the result is pending and prevent it when the combined risk reaches the blocking threshold. An inaccessible challenge page is reported as unverified rather than safe or confirmed phishing.

## Run locally

### 1. Install Python dependencies

Use a Python environment compatible with the pinned versions in `PhishLens/src/requirements.txt`. That file includes PyTorch/CUDA packages, so choose a PyTorch build that matches the machine if the pinned CUDA dependencies are unsuitable. Flask and Flask-CORS are also imported by `app.py`.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r PhishLens\src\requirements.txt
python -m pip install Flask Flask-Cors
```

### 2. Start the backend

From the repository root, run:

```powershell
python app.py
```

The backend loads the model from `PhishLens/src/model` and listens on ports 5000 and 5024. Confirm it responds at `http://localhost:5000/health`.

### 3. Load the browser extension

1. Open the extensions page in Chrome, Edge, Brave, or another Chromium-based browser.
2. Enable **Developer mode**.
3. Choose **Load unpacked** and select `PhishLens/phishlang_clientside_app/extension_unpacked`.
4. Open a page and use the extension popup to view the assessment. Use only harmless test pages when checking warning or submission-blocking behavior.

## Project paths

| Path | Purpose |
| --- | --- |
| `app.py` | Flask/MobileBERT backend used by the extension |
| `PhishLens/src/model/` | Saved MobileBERT model and tokenizer files |
| `PhishLens/src/requirements.txt` | Python model/runtime dependencies |
| `PhishLens/phishlang_clientside_app/extension_unpacked/` | PhishLens Chromium extension |
| `PhishLens/phishlang_clientside_app/extension_unpacked/src/content-script.js` | Page inspection and form-submission handling |
| `PhishLens/phishlang_clientside_app/extension_unpacked/src/service-worker.js` | Backend, navigation, and URL-check coordination |
| `PhishLens/phishlang_clientside_app/extension_unpacked/src/risk-engine.js` | Evidence scoring and outcome selection |
| `PhishLens/phishlang_clientside_app/extension_unpacked/src/detectors/visual-threat-detector.js` | QR, overlay, and image-metadata checks |

## Scope and limitations

- PhishLens is a layered prototype; its heuristics and model output can be wrong. A warning is a risk signal, not a guarantee that a page is malicious or safe.
- The visual-related detectors are heuristic. The image check uses accessible metadata and context rather than OCR or screenshot-based visual recognition.
- The backend fetches the supplied page URL from the host machine. The target site can receive a request from that machine, and the URL is sent from the extension to the local backend. This is not an offline-only scan.
- The extension uses broad page host permissions to inspect visited HTTP/HTTPS pages. Browser APIs and same-origin rules limit what it can observe or block; it cannot inspect cross-origin iframe internals.
- The backend currently binds to `0.0.0.0` while serving ports 5000 and 5024. Run it only in a trusted environment and do not expose those ports to an untrusted network.
- CAPTCHA or access-denied detection is limited to observable response/status and page-content patterns. It does not solve or bypass challenges.

## Reference

Sayak Saha Roy and Shirin Nilizadeh, “PhishLang: A Real-Time, Fully Client-Side Phishing Detection Framework Using MobileBERT,” NDSS Symposium 2026. [Paper page](https://www.ndss-symposium.org/ndss-paper/phishlang-a-real-time-fully-client-side-phishing-detection-framework-using-mobilebert/) · [PDF](https://www.ndss-symposium.org/wp-content/uploads/2026-s1037-paper.pdf).
