# ScamGuard

ScamGuard is a Python prototype that uses Google Gemini to flag potentially deceptive text messages. Give it one message or a list of messages. The detector sends each message to Gemini with instructions to classify it as `Scam`, `Not Scam`, or `Uncertain` and explain which warning signs it found.

## How detection works

1. `ScamDetector.detect()` passes the message to the prompt builder. The builder uses the `react` strategy, which loads instructions from `llm/prompts/react.md` and appends the message.
2. `LLMExecutor` sends the prompt through `LLMClient` and returns Gemini's response text. The client makes up to four attempts by default, with waits of 2, 4, and 8 seconds between failed attempts.
3. `OutputParser` extracts a JSON object from the response. The prompt requests four fields.

   | Field | Meaning |
   | --- | --- |
   | `label` | Expected classification of `Scam`, `Not Scam`, or `Uncertain`. |
   | `reasoning` | Gemini's explanation for its classification. |
   | `intent` | Gemini's description of the message's apparent purpose. |
   | `risk_factors` | Warning signs such as urgency, impersonation, or requests for money. |

The parser returns `Uncertain` when it cannot extract a usable JSON object or recognize the label. It fills in missing explanations and intent and keeps string entries in the risk-factor list. Request failures propagate from `detect()`. In `detect_batch()`, the detector processes messages in order and records an `Uncertain` result with `processing_error` for individual messages that raise an exception.

## Setup and usage

Run these commands from the project folder. The requirements specify Python 3.13.

```bash
python3.13 -m venv .venv313
source .venv313/bin/activate
python -m pip install -r requirements.txt
```

Set `GEMINI_API_KEY` in your local `.env` file or shell environment. You can set `DEFAULT_MODEL` to a Gemini model available to your account. The fallback in `config.py` is `gemini-3.5-flash-lite`. Each live request sends the message text to Google Gemini.

Run `python main.py` to classify a message interactively. To evaluate predictions against labeled messages, run `python evaluate.py test_scam_dataset.csv`. Both commands make live Gemini requests.

Run `python -m streamlit run streamlit/app.py` to open the web app.

- **Single Message** analyzes pasted messages from WhatsApp, email, SMS, Telegram, Instagram, Facebook Messenger, Signal, or another source. Select the source to tailor the analysis. For email, paste the subject or body and optionally include the From and Reply-to addresses. Other sources accept an optional sender name, number, or handle. The scan sends the supplied fields to Gemini.
- **Sign in** opens a dedicated page at `/login`. Use a local username and password, Google, or GitHub. Guests can still run scans and inspect links.
- **Review History** opens your saved reviews and decision summary. Once signed in, run a single-message scan, choose `Spam`, `Not Spam`, or `Not Sure`, and optionally add your reasoning. ScamGuard starts a discussion using the original scan and your feedback. You can ask follow-up questions, revise your decision, filter by decision or message source, or delete a review.
- **Batch Scan** accepts an unlabeled UTF-8 CSV with a `text`, `message_text`, or `message` column. Choose how many rows to scan, review the outcomes, and download a JSON report. The report includes blank or failed rows with their original record numbers, counting from 1 after the header.
- **Link Inspector** checks a full HTTP or HTTPS address for signals such as an IP address, a known shortener, or user information before the hostname. The check works without a Gemini key or network requests. The destination remains unverified.
- **Dataset Evaluation** compares predictions against the CSV's `label` column and shows accuracy, recall, and F1.

Review history compares the latest human decision with the original model assessment. It counts a review as uncertain if either side is unsure. Earlier decisions and the conversation remain visible. Accounts and reviews persist across restarts in `outputs/reviews.sqlite3`. Each account can access only its own reviews through the app. Reviews saved before accounts were added stay in the database without an owner and are hidden from account histories. Starting or continuing a discussion sends the review context to Gemini.

## Configure Google and GitHub sign-in

Install the updated requirements and copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml`. Generate a cookie secret with `python -c "import secrets; print(secrets.token_urlsafe(48))"` and enter it in the private file. Restart ScamGuard after editing the file. Remove a provider's section to leave that option disabled.

- **Google**. Create a Web application OAuth client in Google Auth Platform. Register `http://localhost:8501/oauth2callback` as an authorized redirect URI for local use and enter the Google client ID and secret under `[auth.google]`. [Streamlit's Google sign-in setup](https://docs.streamlit.io/develop/tutorials/authentication/google)
- **GitHub**. Create an Auth0 Regular Web Application and enable its GitHub social connection. In GitHub, register an OAuth app with the callback URL provided by Auth0, then enter those GitHub credentials in the Auth0 connection. In the Auth0 application, allow the Streamlit callback and app logout URL, then enter the **Auth0 application's** client ID, secret, and tenant metadata URL under `[auth.github]`. [Auth0's GitHub connection setup](https://auth0.com/docs/authenticate/identity-providers/social-identity-providers/github)

For a deployed app, use its HTTPS origin and callback in both the private secrets file and the provider settings. Local, Google, and GitHub identities have separate histories. Signing in again with the same provider account reopens its history.

To use the detector from Python, run the following example.

```bash
python - <<'PY'
from pipeline.scam_detector.detector import ScamDetector

detector = ScamDetector()
result = detector.detect("Your order is ready for pickup.")
print(result)

# For multiple messages, call detector.detect_batch(messages).
PY
```

## Project files

| File | Purpose |
| --- | --- |
| `README.md` | Explains the project, setup, and file layout. |
| `main.py` | Prompts for one message in the terminal and prints the detection result. |
| `evaluate.py` | Reads labeled messages from a CSV, runs batch detection, and reports accuracy, recall, and F1 scores. |
| `config.py` | Loads `.env`, defines model and retry settings, configures dataset paths and column names, and creates the `logs/` and `outputs/` directories when imported. Its `get_dataset_path()` helper looks for a file at the supplied path and then relative to the project root. |
| `utils.py` | Provides shared helpers for logging, reading prompt files, and extracting JSON from model responses. |
| `requirements.txt` | Pins the dependencies, including the Gemini SDK, python-dotenv, pandas, Pydantic, Streamlit, and tqdm. |
| `.env` | Holds local environment settings. Detection reads `GEMINI_API_KEY` and the optional `DEFAULT_MODEL`. |
| `dataset.csv` | Contains 1,000 labeled messages, evenly split between `Scam` and `Not Scam`. Its columns are `message_text`, `label`, `intent_type`, and `flag_reason`. The CSV can supply inputs and reference labels for evaluation. The detector takes message strings directly. |
| `test_scam_dataset.csv` | Contains eight labeled examples for evaluating the detector. Its columns are `text` and `label`. |
| `llm/__init__.py` | Empty file that marks `llm` as a Python package. |
| `llm/client.py` | Instantiates the Gemini client, makes text-generation requests, and retries failures with exponential backoff. |
| `llm/prompts.py` | Loads the prompt template and appends the input message after trimming surrounding whitespace. |
| `llm/prompts/react.md` | Defines the analysis instructions, expected JSON fields, and warning signs for Gemini to consider. |
| `pipeline/__init__.py` | Empty file that marks `pipeline` as a Python package. |
| `pipeline/accounts.py` | Manages local sign-in and stores salted password hashes in SQLite. |
| `pipeline/link_inspector.py` | Parses HTTP and HTTPS addresses locally and reports visible warning signs. |
| `pipeline/reviews.py` | Stores review decisions and discussions in SQLite and builds the follow-up conversation prompt. |
| `pipeline/scam_detector/__init__.py` | Empty file that marks `scam_detector` as a Python subpackage. |
| `pipeline/scam_detector/detector.py` | Exposes `ScamDetector` and coordinates prompt building, execution, and parsing for single messages and batches. |
| `pipeline/scam_detector/builder.py` | Dispatches to the prompt generator for the supported `react` strategy and raises an error for other strategies. |
| `pipeline/scam_detector/executor.py` | Connects the detector to `LLMClient` and logs the request and response lengths. |
| `pipeline/scam_detector/parser.py` | Converts the text response to a dictionary and supplies an `Uncertain` fallback when JSON extraction fails. |

## Other folders

| Path | Purpose |
| --- | --- |
| `streamlit/` | Web app for single messages, batch scans, link inspection, and labeled dataset evaluation. |
| `logs/` | Empty directory configured for log files. The current logger sends messages to the console. |
| `outputs/` | Holds the local review history database. |
| `.venv/` | Local virtual environment containing interpreter links, activation scripts, and installed packages. |
| `__pycache__/` | Generated Python bytecode caches found at the root and in the packages. |
