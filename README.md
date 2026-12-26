# PhishGuard

PhishGuard is a small Flask project I built to practise the kind of first-pass checks an SOC analyst might do when reviewing a suspicious email. It takes an email body (and optional headers), looks for a few common warning signs, checks any extracted URLs, and saves the investigation so it can be reviewed later.

This is an educational project. It is not a production email-security product and its score should be treated as a starting point for investigation, not a final verdict.

## What it does

- Checks an email body for a configured set of suspicious phrases.
- Extracts HTTP and HTTPS links from the email text.
- Flags a few URL characteristics, such as an IP address in place of a hostname, plain HTTP, embedded credentials, and unusual ports.
- Calculates a rule-based score from 0 to 100 and labels the result Low, Medium, or High.
- Looks up existing URL reports through the VirusTotal API.
- Reads the From, Reply-To, and Return-Path fields from pasted email headers.
- Displays SPF, DKIM, and DMARC results when they are present in the supplied `Authentication-Results` header.
- Saves investigations in a local SQLite database.
- Lets you search and filter saved cases, view their details, and delete individual records.
- Creates a downloadable HTML investigation report.

## Tools and libraries

- Python
- Flask
- HTML and CSS
- SQLite
- Requests
- python-dotenv
- VirusTotal API

## Project files

```text
PhishGuard/
├── app.py
├── README.md
├── requirements.txt
├── .gitignore
└── screenshots/
    ├── dashboard.png
    ├── analysis-results.png
    ├── investigation-history.png
    └── report.png
```

The app creates `phishguard.db` automatically when it starts. Keep that database local if it contains real or sensitive email data.

## Run it locally

### 1. Get the project

```bash
git clone https://github.com/YOUR-USERNAME/PhishGuard.git
cd PhishGuard
```

### 2. Create and activate a virtual environment

On Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, you can use the Command Prompt activation script instead:

```bat
.venv\Scripts\activate.bat
```

### 3. Install the dependencies

```bash
pip install -r requirements.txt
```

### 4. Add the VirusTotal API key

Create a file named `.env` in the project folder:

```env
VT_API_KEY=your_virustotal_api_key
```

The app can still run without a key, but VirusTotal lookups will return a configuration message. Do not commit `.env` or share the key in screenshots.

### 5. Start the app

```bash
python app.py
```

Then open <http://127.0.0.1:5000> in your browser.

## How I tested it

I tested the main workflow with sample email text and fabricated headers, including:

- A normal email with no suspicious phrases.
- A phishing-style email with suspicious wording.
- Emails with no links and with multiple links.
- Missing email headers.
- A malformed URL.
- A header example with a From/Reply-To mismatch and SPF, DKIM, and DMARC results.
- Investigation search, filters, details, deletion, and report download.
- Restarting the Flask app to check that saved cases remained in SQLite.
- VirusTotal error handling with an unavailable or invalid API key.

These tests were carried out locally using sample data. They do not establish that the tool detects every phishing email or that its results are suitable for operational security decisions.

## Important limitations

- The risk score is based on a small set of rules and phrases. It is not a machine-learning classifier and can miss threats or flag harmless messages.
- URL checks are basic pattern checks, not a full URL reputation or sandbox analysis.
- VirusTotal lookups retrieve existing reports; they do not prove a URL is safe. A missing report or zero detections is not a safety guarantee.
- SPF, DKIM, and DMARC values are read from the pasted `Authentication-Results` header. PhishGuard does not independently verify those authentication mechanisms.
- The app is intended for local learning and demonstration. Do not paste confidential email content into an untrusted environment.

## Screenshots

Save your own current screenshots in the `screenshots/` folder, then update the filenames below if needed.


## Project Screenshots

## Project Screenshots

### 1. Main Dashboard
![PhishGuard Dashboard](screenshots/dashboard.png.png)

### 2. Email Analysis and Risk Assessment
![Email Analysis Results](screenshots/analysis-results1.png.png)

### 3. Security Evidence and Threat Intelligence
![Security Evidence](screenshots/analysis-results2.png.png)

### 4. Investigation History
![Investigation History](screenshots/investigation-history.png)

### 5. Downloadable Investigation Report
![Investigation Report](screenshots/report.png)


## What I learned

While building this project, I practised working with Flask routes and forms, parsing email headers, making an API request, handling API errors, applying simple detection rules, storing records in SQLite, and presenting investigation results in a web interface.

## Author

MCA student | Cybersecurity learner

Project: PhishGuard — Phishing Email Investigation & Threat Intelligence Dashboard
