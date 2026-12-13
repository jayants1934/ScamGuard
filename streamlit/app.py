import sqlite3
import sys
from dataclasses import asdict
from importlib.util import find_spec
from pathlib import Path

import pandas as pd
import streamlit as st

# Streamlit runs this script from a subdirectory of the project.
sys.path.append(str(Path(__file__).resolve().parents[1]))

from config import LABEL_COLUMN, OUTPUTS_DIR, TEXT_COLUMNS
from evaluate import calculate_metrics
from llm.prompts import CHANNEL_GUIDANCE, MessageContext
from pipeline.accounts import Account, AccountStore
from pipeline.link_inspector import inspect_link
from pipeline.reviews import DECISIONS, Review, ReviewStore, decision_event, discuss_review
from pipeline.scam_detector.detector import ScamDetector
from pipeline.social_auth import SOCIAL_PROVIDERS, configured_providers, social_identity
from utils import get_logger


logger = get_logger(__name__)
database_path = OUTPUTS_DIR / "reviews.sqlite3"


def sign_out():
    st.session_state.clear()
    if st.user.to_dict().get("is_logged_in"):
        st.logout()


def current_account(providers: dict[str, str], claims: dict) -> Account | None:
    identity = social_identity(claims, providers)
    cached = st.session_state.get("social_session")
    if identity is not None:
        key = (identity.issuer, identity.subject)
        if cached and cached[0] == key:
            return cached[1]
        st.session_state.clear()
        account = AccountStore(database_path).from_social_identity(*key, identity.display_name)
        st.session_state.social_session = (key, account)
        return account
    if cached or (claims.get("is_logged_in") and "account" in st.session_state):
        st.session_state.clear()
    return st.session_state.get("account")


def show_sign_in():
    st.page_link(workspace_page, label="Back to ScamGuard", icon=":material/arrow_back:")
    with st.container(border=True, key="card_account"):
        st.header("Sign in")
        if account is not None:
            st.text(f"Signed in as {account.display_name or account.username}")
            st.page_link(workspace_page, label="Open ScamGuard")
            st.button("Sign out", on_click=sign_out)
            return
        if claims.get("is_logged_in"):
            st.warning("This sign-in is expired or unavailable. Clear it to try again.")
            st.button("Clear sign-in", on_click=sign_out)
            return

        st.caption("Sign in to save reviews, continue discussions, and see your decision history.")
        provider_columns = st.columns(2)
        auth_available = find_spec("authlib") is not None
        for column, (provider, label) in zip(provider_columns, SOCIAL_PROVIDERS.items(), strict=True):
            column.button(
                f"Continue with {label}",
                on_click=st.login,
                args=(provider,),
                disabled=provider not in providers or not auth_available,
                use_container_width=True,
            )
        if len(providers) < len(SOCIAL_PROVIDERS) or not auth_available:
            st.caption("Social sign-in is available once the provider credentials are configured.")
        st.divider()
        mode = st.radio("Account action", ("Sign in", "Create account"), horizontal=True)
        creating = mode == "Create account"
        with st.form(f"account_{mode}", border=False, clear_on_submit=True):
            username = st.text_input("Username", max_chars=32)
            password = st.text_input(
                "Password", type="password", max_chars=128,
                help="Use 15–128 characters." if creating else None,
            )
            repeated = st.text_input("Confirm password", type="password", max_chars=128) if creating else ""
            submitted = st.form_submit_button(mode, type="primary")
        if not submitted:
            return
        if creating and password != repeated:
            st.warning("The passwords do not match.")
            return
        accounts = AccountStore(database_path)
        try:
            signed_in_account = accounts.create(username, password) if creating else accounts.sign_in(username, password)
        except ValueError as exc:
            st.warning(str(exc))
            return
        except sqlite3.Error:
            logger.exception("Account storage is unavailable")
            st.error("Account storage is unavailable. Please try again.")
            return
        if signed_in_account is None:
            st.error("Sign-in failed. Check your credentials or wait a minute before retrying.")
            return
        st.session_state.account = signed_in_account
        st.switch_page(workspace_page)


def message_csv(key: str, require_labels: bool = False):
    uploaded_file = st.file_uploader("Upload a CSV", type=["csv"], key=key)
    if uploaded_file is None:
        return None

    try:
        data = pd.read_csv(uploaded_file, dtype=str, keep_default_na=False, skip_blank_lines=False)
    except (pd.errors.EmptyDataError, pd.errors.ParserError, UnicodeError):
        st.error("Upload a readable UTF-8 CSV with a header row.")
        return None

    if not isinstance(data.index, pd.RangeIndex):
        st.error("Each CSV row must match the columns in the header.")
        return None

    text_column = next((name for name in TEXT_COLUMNS if name in data.columns), None)
    if text_column is None:
        st.error(f"Include a message column named {', '.join(TEXT_COLUMNS)}.")
        return None
    if require_labels and LABEL_COLUMN not in data.columns:
        st.error("Include a label column for dataset evaluation.")
        return None
    if data.empty:
        st.warning("The CSV has no message rows.")
        return None
    return data, text_column


def show_single_message(review_store: ReviewStore | None):
    inputs, assessment = st.columns([1.15, 1], gap="large")
    with inputs, st.container(border=True, key="card_message"):
        st.header("Analyze a message")
        channel = st.selectbox("Message source", tuple(CHANNEL_GUIDANCE))
        subject = reply_to = ""
        with st.form(f"single_message_{channel}", border=False):
            if channel == "Email":
                sender_col, reply_col = st.columns(2)
                sender = sender_col.text_input("From address (optional)")
                reply_to = reply_col.text_input("Reply-to address (optional)")
                subject = st.text_input("Subject")
                message = st.text_area("Email body", height=190, placeholder="Paste the email here")
            else:
                sender = st.text_input("Sender name, number, or handle (optional)")
                message = st.text_area("Message", height=190, placeholder="Paste a suspicious message")
            submitted = st.form_submit_button("Analyze message", type="primary", use_container_width=True)
        st.caption("ScamGuard sends the text and sender details you enter to Google Gemini.")

        if submitted:
            st.session_state.pop("single_result", None)
            st.session_state.pop("single_review_id", None)
            if not message.strip() and not subject.strip():
                st.warning("Enter an email subject or body." if channel == "Email" else "Enter a message to analyze.")
            else:
                try:
                    context = MessageContext(channel=channel, sender=sender, subject=subject, reply_to=reply_to)
                    with st.spinner("Analyzing message…"):
                        result = ScamDetector().detect(message, context=context)
                    st.session_state.single_result = (context, message, result)
                except Exception:
                    logger.exception("Single message scan failed")
                    st.error("The scan failed. Check the Gemini configuration and try again.")

    scan = st.session_state.get("single_result")
    with assessment, st.container(border=True, key="card_assessment"):
        st.header("Assessment")
        if scan is None or scan[0].channel != channel:
            st.html("""
                <div class="sg-empty">
                    <span class="sg-empty-icon" aria-hidden="true">✓</span>
                    <strong>Awaiting a message</strong>
                    <p>Your verdict, risk factors, and explanation will appear here after a scan.</p>
                </div>
            """)
            return

        context, message, result = scan
        show_assessment(result)

    if review_store is None:
        st.info("Sign in to save your decision and start a discussion.")
        st.page_link(login_page, label="Open sign-in")
        return

    review_id = st.session_state.get("single_review_id")
    review = review_store.get(review_id) if review_id else None
    if review is None:
        with st.container(border=True, key="card_decision"):
            st.subheader("Make your decision")
            st.caption("Saving stores the message and discussion on this server. Gemini receives the review context to reply.")
            event = review_decision_form("initial_review", "Save decision and start discussion")
            if event is None:
                return
            review = review_store.create(message, asdict(context), result, event)
            st.session_state.single_review_id = review.id
            answer_review(review, review_store)

    with st.container(border=True, key="card_single_discussion"):
        show_review_discussion(review, "single", review_store)


def show_assessment(result: dict):
    label = result["label"]
    show_label = {"Scam": st.error, "Not Scam": st.success}.get(label, st.warning)
    show_label(label)
    st.subheader("Apparent intent")
    st.text(result["intent"])
    if result["risk_factors"]:
        st.subheader("Risk factors")
        for factor in result["risk_factors"]:
            st.text(f"• {factor}")
    with st.expander("Classification explanation"):
        st.text(result["reasoning"])


def review_decision_form(key: str, action: str, current_decision: str | None = None) -> dict | None:
    with st.form(key, border=False):
        decision = st.radio(
            "Your decision",
            DECISIONS,
            index=DECISIONS.index(current_decision) if current_decision else None,
            horizontal=True,
        )
        feedback = st.text_area("What influenced your decision? (optional)")
        submitted = st.form_submit_button(action, type="primary")
    if submitted:
        if decision:
            return decision_event(decision, feedback)
        st.warning("Choose Spam, Not Spam, or Not Sure.")
    return None


def answer_review(review: Review, review_store: ReviewStore):
    try:
        with st.spinner("ScamGuard is reviewing your feedback…"):
            reply = discuss_review(review)
    except Exception:
        logger.exception("Review conversation request failed")
        return
    review_store.append(review, {"type": "assistant", "text": reply})


def show_review_discussion(review: Review, location: str, review_store: ReviewStore):
    key = f"{location}_{review.id}"
    st.subheader("Review discussion")
    model, human, comparison = st.columns(3)
    model.metric("ScamGuard verdict", review.assessment["label"])
    human.metric("Your decision", review.latest_decision["decision"])
    comparison.metric("Comparison", review.comparison)
    for event in review.events:
        role = "assistant" if event["type"] == "assistant" else "user"
        with st.chat_message(role):
            if event["type"] == "decision":
                st.markdown(f"**{event['decision']}**")
            if event["text"]:
                st.text(event["text"])

    if review.events[-1]["type"] != "assistant":
        st.info("Your input is saved. ScamGuard's reply is still pending.")
        if st.button("Retry reply", key=f"{key}_retry"):
            answer_review(review, review_store)
            st.rerun()
    else:
        message = st.chat_input("Ask about the evidence or add context", key=f"{key}_chat")
        if message and message.strip():
            if review_store.append(review, {"type": "user", "text": message.strip()}):
                answer_review(review, review_store)
            st.rerun()

    with st.expander("Revise your decision"):
        event = review_decision_form(
            f"{key}_revise_{len(review.events)}", "Save revised decision", review.latest_decision["decision"]
        )
    if event:
        if review_store.append(review, event):
            answer_review(review, review_store)
        st.rerun()


def show_review_history(review_store: ReviewStore | None):
    st.header("Review history")
    if review_store is None:
        st.info("Sign in to see your review history.")
        st.page_link(login_page, label="Open sign-in")
        return

    reviews = review_store.list_reviews()
    if not reviews:
        st.html("""
            <div class="sg-empty">
                <span class="sg-empty-icon" aria-hidden="true">↺</span>
                <strong>No saved reviews</strong>
                <p>Open Single Message, run a scan, and save your decision to start a review.</p>
            </div>
        """)
        return

    summary = st.columns(4)
    summary[0].metric("Reviews", len(reviews))
    for column, outcome in zip(summary[1:], ("Agreement", "Disagreement", "Uncertain"), strict=True):
        column.metric(outcome, sum(review.comparison == outcome for review in reviews))
    st.caption("Counts compare the latest human decision with the original model assessment. Either side can mark a case uncertain.")

    library, discussion = st.columns([1, 1.7], gap="large")
    with library, st.container(border=True, key="card_saved_reviews"):
        st.subheader("Saved reviews")
        selected_decision = st.selectbox("Filter by your decision", ("All decisions", *DECISIONS))
        sources = sorted({review.context["channel"] for review in reviews})
        selected_source = st.selectbox("Filter by message source", ("All sources", *sources))
        filtered = {
            review.id: review for review in reviews
            if (selected_decision == "All decisions" or review.latest_decision["decision"] == selected_decision)
            and (selected_source == "All sources" or review.context["channel"] == selected_source)
        }
        if not filtered:
            st.info("No reviews match these filters.")
            return

        labels = {}
        for review_id, review in filtered.items():
            preview = review.context.get("subject") or review.message
            preview = " ".join(preview.split())[:60]
            labels[review_id] = f"{review.context['channel']} · {preview}"
        review_id = st.selectbox("Open a saved review", list(filtered), format_func=labels.__getitem__)
        review = filtered[review_id]
        time = review.created_at[:16].replace("T", " ")
        st.caption(f"Saved {time} UTC")

        with st.expander("Original message and assessment"):
            for field, title in (("sender", "Sender"), ("subject", "Subject"), ("reply_to", "Reply-to")):
                value = review.context.get(field)
                if value:
                    st.markdown(f"**{title}**")
                    st.text(value)
            st.text(review.message)
            show_assessment(review.assessment)

        with st.expander("Delete this review"):
            confirmed = st.checkbox("Remove the saved decision and discussion", key=f"delete_{review.id}")
            if st.button("Delete review", disabled=not confirmed, key=f"delete_button_{review.id}"):
                review_store.delete(review)
                st.rerun()

    with discussion, st.container(border=True, key="card_history_discussion"):
        show_review_discussion(review, "history", review_store)


def show_batch_scan():
    st.header("Scan messages from a CSV")
    st.caption("Use a text, message_text, or message column. Scans send the selected messages to Google Gemini.")
    loaded = message_csv("batch_csv")
    if loaded is None:
        st.session_state.pop("batch_report", None)
        return

    data, text_column = loaded
    messages = data[text_column]
    limit = st.number_input("Rows to scan", 1, len(data), min(50, len(data)), key="batch_limit")
    selected = messages.iloc[:limit]
    # Tie the report to the uploaded file and the selected row limit.
    selection = (st.session_state.batch_csv.file_id, limit)
    if st.button("Scan messages", type="primary"):
        st.session_state.pop("batch_report", None)
        valid = [(index + 1, message) for index, message in selected.items() if message.strip()]
        if not valid:
            st.warning("The selected rows contain no messages.")
        else:
            try:
                with st.spinner(f"Scanning {len(valid)} messages…"):
                    predictions = ScamDetector().detect_batch([message for _, message in valid])
                results_by_row = dict(zip((row for row, _ in valid), predictions, strict=True))
                rows = []
                for index, message in selected.items():
                    result = results_by_row.get(index + 1)
                    row = {"row": index + 1, "message": message}
                    if result is None:
                        row["status"] = "Blank message"
                    elif "processing_error" in result["risk_factors"]:
                        row["status"] = "Scan failed"
                    else:
                        row.update(result, status="Scanned")
                    rows.append(row)
                st.session_state.batch_report = (selection, rows)
            except Exception:
                logger.exception("Batch scan failed")
                st.error("The scan failed. Check the Gemini configuration and try again.")

    report = st.session_state.get("batch_report")
    if report is None or report[0] != selection:
        return

    results = pd.DataFrame(report[1])
    results = results.reindex(columns=["row", "message", "status", "label", "intent", "risk_factors", "reasoning"])
    metrics = st.columns(4)
    for column, label in zip(metrics[:3], ("Scam", "Not Scam", "Uncertain"), strict=True):
        column.metric(label, int(results["label"].eq(label).sum()))
    metrics[3].metric("Skipped or failed", int(results["status"].ne("Scanned").sum()))
    st.dataframe(
        results,
        hide_index=True,
        use_container_width=True,
        column_config={
            "row": st.column_config.NumberColumn("Row", width="small"),
            "message": st.column_config.TextColumn("Message", width="large"),
            "status": "Status",
            "label": "Verdict",
            "intent": "Apparent intent",
            "risk_factors": st.column_config.ListColumn("Risk factors"),
            "reasoning": "Explanation",
        },
    )
    st.download_button(
        "Download results (JSON)",
        results.to_json(orient="records", force_ascii=False, indent=2),
        file_name="scamguard-results.json",
        mime="application/json",
    )


def show_link_inspector():
    inputs, assessment = st.columns([1.15, 1], gap="large")
    with inputs, st.container(border=True, key="card_link_input"):
        st.header("Inspect a link")
        with st.form("link_inspection", border=False):
            url = st.text_input("HTTP or HTTPS link", placeholder="https://example.com")
            submitted = st.form_submit_button("Inspect link", type="primary", use_container_width=True)
        st.caption("Checks the URL locally without visiting the site or sending it to Gemini.")

        if submitted:
            st.session_state.pop("link_result", None)
            try:
                st.session_state.link_result = inspect_link(url)
            except ValueError as exc:
                st.warning(str(exc))

    with assessment, st.container(border=True, key="card_link_signals"):
        st.header("Link details")
        result = st.session_state.get("link_result")
        if result is None:
            st.html("""
                <div class="sg-empty">
                    <span class="sg-empty-icon" aria-hidden="true">↗</span>
                    <strong>Awaiting a link</strong>
                    <p>The hostname and visible warning signs will appear here.</p>
                </div>
            """)
            return

        host, signals = result
        st.subheader("Hostname")
        st.code(host, language=None)
        if signals:
            st.warning("Review the warning signs below.")
            for signal in signals:
                st.text(f"• {signal}")
        else:
            st.info("No warning signs found in the address. The destination is unverified.")


def show_evaluation():
    st.header("Evaluate a labeled dataset")
    st.caption("Upload a CSV with messages and their expected labels. Evaluation sends the messages to Google Gemini.")
    loaded = message_csv("evaluation_csv", require_labels=True)
    if loaded is None:
        return

    data, text_column = loaded
    with st.expander("Sample data"):
        st.dataframe(data.head(), hide_index=True)

    limit = st.number_input("Rows to evaluate", 1, len(data), min(50, len(data)), key="evaluation_limit")
    if not st.button("Evaluate dataset", type="primary"):
        return

    selected = data.iloc[:limit]
    messages = selected[text_column].tolist()
    labels = selected[LABEL_COLUMN].tolist()
    if any(not message.strip() for message in messages) or any(not label.strip() for label in labels):
        st.error("Each selected row needs a message and an expected label.")
        return

    try:
        with st.spinner("Evaluating messages…"):
            predictions = ScamDetector().detect_batch(messages)
            metrics = calculate_metrics(labels, [prediction["label"] for prediction in predictions])
    except Exception:
        logger.exception("Dataset evaluation failed")
        st.error("Evaluation failed. Check the Gemini configuration and try again.")
        return

    accuracy, total, correct = st.columns(3)
    accuracy.metric("Overall accuracy", f"{metrics['accuracy']}%")
    total.metric("Total predictions", metrics["total"])
    correct.metric("Correct predictions", metrics["correct"])
    st.subheader("Per-class metrics")
    st.dataframe(
        pd.DataFrame.from_dict(metrics["class_metrics"], orient="index").rename_axis("Label").reset_index(),
        hide_index=True,
        use_container_width=True,
        column_config={
            "recall": st.column_config.NumberColumn("Recall", format="%.2f%%"),
            "f1_score": st.column_config.NumberColumn("F1 score", format="%.2f%%"),
        },
    )


def show_workspace():
    st.html("""
        <header class="sg-hero">
            <div class="sg-mark" aria-hidden="true"></div>
            <div>
                <h1>ScamGuard</h1>
                <p>Check suspicious messages and links.</p>
            </div>
        </header>
    """)
    _, account_menu = st.columns([4, 1])
    if account is None:
        account_menu.page_link(login_page, label="Sign in", icon=":material/login:")
    else:
        account_menu.page_link(login_page, label="Account", icon=":material/account_circle:")

    review_store = ReviewStore(database_path, account.id) if account else None
    single, history, batch, links, evaluation = st.tabs(
        ["Single Message", "Review History", "Batch Scan", "Link Inspector", "Dataset Evaluation"]
    )
    with single:
        try:
            show_single_message(review_store)
        except sqlite3.Error:
            logger.exception("Could not save or open the message review")
            st.error("Review storage is unavailable. Check that the outputs directory is writable.")
    with history:
        try:
            show_review_history(review_store)
        except sqlite3.Error:
            logger.exception("Could not load review history")
            st.error("Review storage is unavailable. Check that the outputs directory is writable.")
    with batch, st.container(border=True, key="card_batch"):
        show_batch_scan()
    with links:
        show_link_inspector()
    with evaluation, st.container(border=True, key="card_evaluation"):
        show_evaluation()


st.set_page_config(page_title="ScamGuard", layout="wide")
st.html(Path(__file__).with_name("theme.css"))
try:
    providers = configured_providers(st.secrets.get("auth", {}))
except FileNotFoundError:
    providers = {}
claims = st.user.to_dict()
try:
    account = current_account(providers, claims)
except sqlite3.Error:
    logger.exception("Could not load signed-in account")
    st.error("Account storage is unavailable. Please try again.")
    account = None

workspace_page = st.Page(show_workspace, title="ScamGuard", default=True)
login_page = st.Page(show_sign_in, title="Sign in", url_path="login")
st.navigation([workspace_page, login_page], position="hidden").run()
