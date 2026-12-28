CYBERSHIELD – UPGRADED PROJECT
==============================

FILES
-----
index.html  - User interface, dashboard, SMS checker and Gmail section
app.js      - Message analysis, risk scoring, Gmail read-only integration
rules.js    - Editable phishing detection patterns

HOW TO RUN
----------
1. Extract this ZIP file into a folder.
2. Open the folder.
3. Open index.html in a modern browser.
4. Paste a sample SMS into the message box and select "Analyse message".

GMAIL SETUP
-----------
The Gmail feature uses Google Identity Services and the Gmail API with the
gmail.readonly scope. A valid OAuth web client ID and an authorised JavaScript
origin are required in Google Cloud Console. The client ID currently included
in app.js was copied from the original project; replace it if it is not yours
or if Google rejects it.

For local testing, use a local web server rather than opening the file directly.
For example, from this folder run:
  python -m http.server 8000
Then open:
  http://localhost:8000

WHAT WAS IMPROVED
-----------------
- More contextual phishing patterns rather than single-word matches.
- URL checks for shortened links, IP-address links, HTTP links and suspicious
  domain endings.
- Three risk levels: Low (0-29), Suspicious (30-59), High (60-100).
- Explanations for why a message received its score.
- Dashboard counters and recent session history.
- Clear buttons for the message form and session history.
- Safer DOM rendering using textContent.

IMPORTANT LIMITATIONS
---------------------
This is a rule-based educational prototype, not a production-grade security
scanner or a trained AI model. It can miss new scams and can flag legitimate
messages. A low score does not mean a message is safe.

Never enter real passwords, OTPs, PINs or banking details into a test page.
Verify financial or account requests using the organisation's official app
or website, not a link in a suspicious message.

The Gmail feature requests read-only access to recent inbox messages. Review
the permissions carefully before granting access.
