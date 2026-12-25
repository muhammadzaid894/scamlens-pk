import streamlit as st
from analyzer import analyze_message
from data.samples import SAMPLE_MESSAGES
from storage import clear_history, compute_summary_stats, load_history, save_scan_record

st.set_page_config(
    page_title="ScamLens PK — Explainable Scam Message Detector",
    page_icon="🛡️",
    layout="wide",
)

# Initialize session state variables
if "message_input" not in st.session_state:
    st.session_state.message_input = ""
if "last_result" not in st.session_state:
    st.session_state.last_result = None
if "validation_error" not in st.session_state:
    st.session_state.validation_error = ""


def load_sample(sample_key: str) -> None:
    st.session_state.message_input = SAMPLE_MESSAGES[sample_key]
    st.session_state.validation_error = ""


def reset_form() -> None:
    st.session_state.message_input = ""
    st.session_state.last_result = None
    st.session_state.validation_error = ""


# Header Banner
st.title("🛡️ ScamLens PK")
st.caption("EXPLAINABLE MESSAGE SECURITY • Offline Rule-Based Prototype (English & Roman Urdu)")

# Two-column main workspace
left_col, right_col = st.columns([1.25, 1], gap="large")

with left_col:
    st.subheader("Analyze a message")
    st.write("Paste an SMS, email, or messaging-app message below.")

    # Quick sample buttons
    st.markdown("**Try a sample message:**")
    sample_cols = st.columns(2)
    sample_keys = list(SAMPLE_MESSAGES.keys())
    for idx, key in enumerate(sample_keys):
        target_col = sample_cols[idx % 2]
        target_col.button(key, key=f"btn_{idx}", use_container_width=True, on_click=load_sample, args=(key,))

    st.text_area(
        "Message content",
        key="message_input",
        height=170,
        placeholder="Example: Your account will be blocked today. Send your OTP now...",
        label_visibility="collapsed",
    )

    save_to_log = st.checkbox("Save scan to local history", value=True)

    action_col1, action_col2, action_col3 = st.columns([1.3, 1, 1.7])
    analyze_clicked = action_col1.button("Analyze Message", type="primary", use_container_width=True)
    action_col2.button("Clear / Reset", use_container_width=True, on_click=reset_form)
    action_col3.markdown("*English + Roman Urdu • Offline check*")

    if analyze_clicked:
        trimmed = st.session_state.message_input.strip()
        if not trimmed:
            st.session_state.validation_error = "Please enter or select a non-empty message before analyzing."
            st.session_state.last_result = None
        elif len(trimmed) > 3000:
            st.session_state.validation_error = "Message is too long (maximum 3,000 characters)."
            st.session_state.last_result = None
        else:
            st.session_state.validation_error = ""
            result = analyze_message(trimmed)
            st.session_state.last_result = result
            if save_to_log:
                save_scan_record(trimmed, result, save_snippet=True)

    if st.session_state.validation_error:
        st.warning(st.session_state.validation_error)

with right_col:
    st.subheader("Scan results")
    result = st.session_state.last_result

    if result is None:
        st.info("Enter a message and click **Analyze Message** to see the estimated risk score and warning signs.")
    else:
        st.metric(label="Estimated Risk Score", value=f"{result['score']} / 100", delta=result["risk_level"])
        st.progress(result["score"] / 100.0)
        st.write(result["summary"])

        st.markdown("### Warning signs detected")
        if not result["findings"]:
            st.success("No scam warning phrases matched in the local rule set.")
        else:
            for item in result["findings"]:
                matched_str = ", ".join(f"`{p}`" for p in item["matched_phrases"])
                st.markdown(
                    f"- **{item['label']}** (+{item['weight']} pts) — {item['explanation']} "
                    f"*(Matched: {matched_str})*"
                )

st.divider()

# Local Scan History & Summary Statistics
st.subheader("Local scan history & summary")
history = load_history()
stats = compute_summary_stats(history)

m1, m2, m3 = st.columns(3)
m1.metric("Total Scans", stats["total_scans"])
m2.metric("Average Risk Score", stats["average_score"])
m3.metric("High / Very High Risk", stats["high_or_very_high"])

if history:
    st.dataframe(history, use_container_width=True, hide_index=True)
    if st.button("Clear Scan History"):
        clear_history()
        st.rerun()
else:
    st.caption("No scans saved yet.")

# Safety & Scope Disclaimer
st.divider()
st.caption(
    "**Disclaimer:** ScamLens PK is an educational, rule-based prototype and not a definitive fraud detector. "
    "Risk scores are estimates and may produce false positives or miss scams. Never share OTPs, passwords, "
    "PINs, or banking details in response to unsolicited messages, and verify senders through official channels. "
    "ScamLens PK does not open links or send messages to external services."
)