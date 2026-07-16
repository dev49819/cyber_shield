# 🛡️ Cyber Shield – Phishing Detection Browser Extension

Cyber Shield is a browser extension designed to help users identify suspicious, phishing, and potentially malicious links while browsing the internet.

The extension allows users to scan URLs directly from their browser and displays a security report based on SSL information, redirects, domain characteristics, IP reputation, threat intelligence, and custom phishing-detection rules.

> This project was developed as a college cybersecurity project for educational and research purposes.

---

## 📌 Project Overview

Cyber Shield helps users check suspicious links before opening them.

Users can scan a URL through the extension interface, browser context menu, selected text, or link-hover functionality. The extension sends the URL to a Python Flask backend, where multiple security checks are performed.

The final result is displayed as a risk score with reasons explaining why the link may be safe or suspicious.

---

## ✨ Features

- Scan suspicious links directly from the browser
- Right-click context-menu URL scanning
- Scan URLs from selected text
- Hover-based link safety popup
- Phishing-risk score
- HTTPS availability check
- SSL certificate analysis
- Redirect-chain detection
- HTTP response-status analysis
- Long URL detection
- Multiple subdomain detection
- IP-based URL detection
- Brand keyword analysis
- IP reputation checking
- Threat-intelligence integration
- Detailed scan results
- Loading animation
- Dark and light mode

---

## 🧩 How It Works

```text
User selects or submits a URL
              ↓
Browser extension sends the URL to the backend
              ↓
Flask backend performs security checks
              ↓
Risk indicators are analyzed
              ↓
A risk score and detailed report are generated
              ↓
Results are displayed inside the extension
```

---

## 🔍 Security Checks

The extension may analyze:

- URL length
- HTTPS usage
- Domain name
- Number of subdomains
- IP address usage
- HTTP response status
- Redirect behavior
- SSL certificate validity
- SSL certificate issuer
- Brand-related keywords
- Hosting provider
- Internet service provider
- Country information
- Known phishing indicators
- IP or domain reputation

---

## 🛠️ Technologies Used

### Browser Extension

- JavaScript
- HTML
- CSS
- Chrome Extension APIs
- Context Menu API
- DOM manipulation
- Fetch API

### Backend

- Python
- Flask
- Requests
- Regular expressions
- REST APIs

### Security Analysis

- SSL certificate inspection
- URL infrastructure analysis
- Brand keyword detection
- Threat-intelligence checks
- IP reputation analysis
- Custom risk-scoring rules

### Development Tools

- Visual Studio Code
- Git
- GitHub
- Browser Developer Tools
- Burp Suite

---

## 📁 Project Structure

```text
cyber_shield/
│
├── phishshield/
│   ├── backend/
│   │   ├── app.py
│   │   ├── ssl_scanner.py
│   │   ├── brand_scanner.py
│   │   ├── infrastructure_scanner.py
│   │   ├── threat_intel_scanner.py
│   │   └── ip_reputation_scanner.py
│   │
│   ├── extension/
│   │   ├── manifest.json
│   │   ├── popup.html
│   │   ├── popup.js
│   │   ├── hover.js
│   │   ├── background.js
│   │   ├── style.css
│   │   └── icons/
│   │
│   └── frontend/
│
├── index.html
├── README.md
└── .gitignore
```

> The exact structure may differ depending on the current repository files.

---

## ⚙️ Backend Setup

### 1. Clone the Repository

```bash
git clone https://github.com/dev49819/cyber_shield.git
cd cyber_shield
```

### 2. Open the Backend Folder

```bash
cd phishshield/backend
```

### 3. Create a Virtual Environment

#### Windows

```bash
python -m venv venv
venv\Scripts\activate
```

#### Linux or macOS

```bash
python3 -m venv venv
source venv/bin/activate
```

### 4. Install Dependencies

```bash
pip install flask requests flask-cors
```

If a `requirements.txt` file is available:

```bash
pip install -r requirements.txt
```

### 5. Start the Backend

```bash
python app.py
```

The backend will normally run at:

```text
http://127.0.0.1:5000
```

---

## 🧩 Install the Browser Extension

1. Open Google Chrome or another Chromium-based browser.
2. Go to:

```text
chrome://extensions/
```

3. Enable **Developer mode**.
4. Click **Load unpacked**.
5. Select the folder containing `manifest.json`.
6. Pin the Cyber Shield extension to the browser toolbar.
7. Make sure the Flask backend is running.
8. Open the extension and scan a URL.

---

## 🖱️ Usage

Users can scan URLs through:

- The extension popup
- Right-click context menu
- Selected text containing a URL
- Link-hover safety popup

Example URL:

```text
https://example.com
```

The extension will return information such as:

- Domain
- HTTPS status
- Redirects
- SSL certificate details
- IP and hosting details
- Detected phishing indicators
- Overall risk score

---

## 📊 Possible Risk Levels

- Safe
- Low Risk
- Suspicious
- High Risk
- Dangerous

The risk level depends on the indicators detected during the scan.

---

## 🚀 Future Improvements

- Real-time automatic page scanning
- Google Safe Browsing integration
- Improved machine-learning detection
- Website screenshot analysis
- Community phishing reports
- Scan-history dashboard
- Exportable PDF reports
- Firefox extension support
- Improved API security
- Cloud backend deployment
- Extension-store publication
- More threat-intelligence sources

---

## 🎓 Learning Outcomes

This project helped me gain practical experience in:

- Browser extension development
- Chrome Extension APIs
- Python and Flask development
- Frontend and backend communication
- REST API integration
- URL-security analysis
- SSL certificate inspection
- Phishing-detection logic
- IP reputation analysis
- Threat-intelligence integration
- Risk-scoring systems
- Git and GitHub

---

## 👨‍💻 Developer

**Dev Saxena**

B.Tech Cyber Security Student

Interested in:

- Ethical hacking
- Bug bounty hunting
- Web application security
- Browser extension development
- Python security tools
- Phishing detection

GitHub: `https://github.com/dev49819`

---

## ⚠️ Disclaimer

Cyber Shield is an educational cybersecurity project.

The extension does not guarantee that every website marked as safe is completely secure or that every suspicious result is malicious. Users should always verify unfamiliar links and avoid entering sensitive information on untrusted websites.

---

## ⭐ Support

Give this repository a star if you find the project useful.

Feedback, suggestions, and contributions are welcome.
