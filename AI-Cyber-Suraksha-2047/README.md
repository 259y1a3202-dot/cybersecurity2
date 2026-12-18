# AI Cyber Suraksha 2047

India's Intelligent Cyber Defence Ecosystem — Phase 1 software demonstration.

The project provides explainable, rule-based URL and SMS triage, UPI safety awareness, saved analysis history, a responsive dashboard, and clearly labeled simulated network events. It does **not** verify UPI transactions, scan networks, or claim trained-model performance. ESP32 work is deferred until the software demo has been tested.

## Project structure

```text
AI-Cyber-Suraksha-2047/
├── backend/
│   ├── data/                 # Local history is created here when using demo storage
│   ├── detectors.py          # Explainable URL, SMS and sample-network heuristics
│   ├── main.py               # FastAPI app and REST endpoints
│   └── storage.py            # Firestore or local JSON demo storage
├── frontend/
│   ├── app.js                # API-backed navigation and UI behavior
│   └── index.html            # Responsive pages and embedded styles
├── tests/
│   └── test_detectors.py
├── .env.example
└── requirements.txt
```

## Run locally

Python 3.10+ is recommended. From this folder, create and activate a virtual environment, then install dependencies:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn backend.main:app --reload
```

Open <http://127.0.0.1:8000/>. Interactive API documentation is at <http://127.0.0.1:8000/docs>.

The application uses local JSON history by default. The dashboard identifies this storage mode. Bootstrap and Chart.js are loaded from public CDNs; an internet connection is needed for those libraries and Google Fonts. Detection and API requests run locally.

## Optional Firestore setup

Create a Firebase project and Firestore database. Create a service-account key with only the permissions needed for the `analyses` collection, store it outside this project, and set:

```powershell
$env:GOOGLE_APPLICATION_CREDENTIALS = "C:\secure\path\service-account.json"
$env:FIREBASE_PROJECT_ID = "your-firebase-project-id"
python -m uvicorn backend.main:app --reload
```

Never commit service-account credentials. If Firestore is configured but cannot initialize, the API reports the initialization error rather than silently switching storage.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | API and storage mode |
| GET | `/api/dashboard` | Counts, recent analysis history, and threat categories |
| POST | `/api/analyze/url` | URL heuristics; JSON body: `{"url":"https://example.com"}` |
| POST | `/api/analyze/sms` | SMS heuristics; JSON body: `{"message":"message text"}` |
| GET | `/api/history?limit=50` | Most recent saved analyses |
| GET | `/api/upi/awareness` | Safety recommendations and educational examples |
| GET | `/api/network/events` | Static simulated event examples; never live scanning |

Analysis responses include `category`, `risk_score`, `reasons`, and an explanation. The scores are heuristic indicators, not probabilities.

## Test

```powershell
python -m unittest discover -s tests -v
```

Manual smoke test: start the API, open the dashboard, analyze a neutral URL and a suspicious OTP/payment message, check that results and history update, then open Network Monitoring and confirm all events are labeled simulated.

## Current phase limitations

- **Detection:** deterministic educational heuristics, not a trained ML model. A “Safe” result is not a guarantee.
- **Network:** fixed simulated examples only; there is no packet capture, probing, or unauthorized scanning.
- **UPI:** common fraud-awareness guidance only; no transaction or payment-request verification.
- **ESP32:** no firmware, hardware credentials, or LED communication is configured yet. Hardware is intentionally out of scope until this software phase is verified.
- **Persistence:** local JSON by default; optional Firestore collection `analyses`.

## Software architecture

```mermaid
flowchart LR
  User[User] --> UI[Responsive browser dashboard]
  UI -->|REST JSON| API[FastAPI]
  API --> URL[URL heuristic rules]
  API --> SMS[SMS heuristic rules]
  API --> Sim[Static simulated network events]
  API --> Awareness[UPI awareness content]
  API --> Store{Analysis storage}
  Store -->|default| JSON[Local JSON history]
  Store -->|optional credentials| Firestore[(Firebase Firestore)]
  API --> UI
```

## Analysis data flow

```mermaid
sequenceDiagram
  participant U as User
  participant B as Browser UI
  participant A as FastAPI
  participant D as Rule detector
  participant S as JSON or Firestore
  U->>B: Submit URL or SMS
  B->>A: POST /api/analyze/{url|sms}
  A->>D: Validate and score indicators
  D-->>A: Category, score, reasons
  A->>S: Save analysis record
  S-->>A: Saved record
  A-->>B: JSON result
  B-->>U: Explain result and refresh dashboard/history
```

