# Real-Time Intrusion Detection System

This project is a Flask-based real-time Intrusion Detection System dashboard that captures network traffic, groups packets into flows, extracts flow features, and applies machine learning models to classify suspicious activity.

The current version of this repository includes:

- a redesigned live dashboard frontend
- a flow detail page
- Socket.IO-based real-time updates
- support for the original legacy ML model stack in Python 3.9
- a safe fallback/demo mode when real capture is unavailable

## Project Overview

The app works in 3 stages:

1. Capture network packets using Scapy + Npcap
2. Convert packets into flows and extract traffic features
3. Run trained ML models on those features and display the results in the browser

The ML setup combines:

- Random Forest for known attack classification
- Autoencoder for anomaly-oriented reconstruction behavior
- LIME-based explanation artifacts for model interpretation support

## Main Files

- `application.py` - main Flask app, real-time capture logic, model loading, and Socket.IO events
- `run_real.bat` - starts the app using the Python 3.9 legacy environment
- `requirements.txt` - lightweight dependency set for modern/demo compatibility
- `requirements-legacy.txt` - original-style legacy dependency set for real model execution
- `flow/` - packet and flow feature extraction logic
- `models/` - trained model artifacts used by the IDS
- `templates/` - dashboard and detail page HTML
- `static/` - CSS, JS, and image assets

## Requirements

For the full real-capture version:

1. Windows
2. Python 3.9.x
3. Npcap installed and working

Recommended versions:

- Python 3.9.13
- Npcap 1.71 or newer

## Setup

Clone the repository and move into the project folder:

```powershell
git clone https://github.com/pratham-2023/Real-Time-Intrusion-Detection-System.git
cd Real-Time-Intrusion-Detection-System
```

Create the Python 3.9 virtual environment:

```powershell
py -3.9 -m venv .venv39
```

Activate it:

```powershell
.\.venv39\Scripts\activate
```

Install the legacy dependencies:

```powershell
python -m pip install -r requirements-legacy.txt
```

## Run The Project

Recommended:

```powershell
.\run_real.bat
```

Alternative:

```powershell
.\.venv39\Scripts\python.exe application.py
```

Open the app at:

```text
http://127.0.0.1:5000
```

## Dashboard Features

- live connection status
- real capture / demo stream status banner
- active source IP chart
- recent flow table
- threat spotlight card
- flow detail drilldown page
- recent flow count and last update time in the top banner

## Real Mode vs Demo Mode

The app supports two operating modes:

### Real Capture Mode

Used when:

- the Python 3.9 legacy environment is active
- model files load correctly
- packet capture support is available through Npcap

In this mode, live traffic is sniffed and classified using the trained artifacts in `models/`.

### Demo Fallback Mode

Used when:

- capture is unavailable
- the legacy model environment is not active
- required dependencies are missing

In this mode, the frontend still works and generates synthetic flow data for presentation/testing.

## Safe Testing

Do not test this project by opening suspicious or malicious links.

Use safe traffic instead:

```powershell
ping 8.8.8.8
nslookup google.com
curl https://example.com
```

You can also generate traffic by:

- opening normal websites
- streaming a video
- using apps that access the internet

These actions should produce visible flows in the dashboard.

## Notes

- The saved ML artifacts are legacy-version sensitive, which is why Python 3.9 is used for the real model path.
- The modernized frontend and app fallback behavior were added so the project remains usable even when the full legacy stack is not available.
- Large model files are stored directly in `models/`, so if you push this project to GitHub, be aware of repository size limits.

