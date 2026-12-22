import hashlib
from collections import Counter

import streamlit as st

from netforge.drift import compare
from netforge.policy import RULES, WEIGHTS, evaluate
from netforge.report import render, summary
from netforge.store import approve, load

st.set_page_config(page_title="NetForge • Network assurance", layout="wide")
st.markdown(
    """<style>
.block-container{padding-top:3rem;max-width:1500px}
[data-testid="stMetric"]{border:1px solid #738c9d55;border-radius:12px;padding:1rem}
h1{letter-spacing:-.04em}
</style>""",
    unsafe_allow_html=True,
)
st.title("NetForge")
st.caption(
    "NETWORK ASSURANCE   /   LOCAL SIMULATION   •   No physical devices connected"
)
histories = load()
if not histories:
    st.info(
        "Run netforge seed and netforge collect in the dashboard working directory."
    )
    st.stop()
data = summary(histories)
if "before" in st.session_state:
    old = st.session_state.pop("before")
    st.success(
        f"Simulation rechecked · {old} → {len(data['failed'])} failures · {data['score']}% compliant"
    )
st.caption("Latest collection · " + data["stamp"])
fleet, device, compliance, changes, remediation = st.tabs(
    ["Fleet", "Device", "Compliance", "Drift", "Remediation"]
)
with fleet:
    a, b, c, d = st.columns(4)
    a.metric("Weighted compliance", f"{data['score']}%")
    a.progress(data["score"] / 100)
    b.metric("Devices", len(histories))
    c.metric("Failed checks", len(data["failed"]))
    d.metric("Golden deviations", sum(bool(x["diff"]) for x in data["changes"]))
    st.subheader("Device inventory")
    st.dataframe(data["rows"], hide_index=True, width="stretch")
    left, right = st.columns(2)
    left.subheader("Failures by severity")
    counts = Counter(x.rule.severity for x in data["failed"])
    left.bar_chart({k: [counts[k]] for k in reversed(WEIGHTS)}, stack=False, height=220)
    right.subheader("Site compliance")
    for site, value in data["sites"].items():
        right.progress(value / 100, text=f"{site} · {value}%")
    for fmt, col in zip(("html", "md"), (left, right)):
        col.download_button("Export " + fmt.upper(), render(data, fmt), "fleet." + fmt)

with device:
    host = st.selectbox("Device hostname", list(histories))
    history = histories[host]
    stamp = st.selectbox("Snapshot history", [t for t, s in history])
    selected = dict(history)[stamp]
    st.caption(
        f"{selected.system.sysDescr} · {selected.system.sysUpTime / 100:.0f} seconds uptime"
    )
    st.subheader("Interfaces")
    st.dataframe(
        [x.model_dump() for x in selected.interfaces], hide_index=True, width="stretch"
    )
    st.subheader("Routing neighbors")
    if selected.neighbors:
        st.dataframe([x.model_dump() for x in selected.neighbors], hide_index=True)
    else:
        st.caption("No neighbors configured")
    st.subheader("Policy evidence")
    st.dataframe(
        [
            {
                "rule": x.rule.description,
                "severity": x.rule.severity,
                "passed": x.passed,
                "evidence": x.evidence,
            }
            for x in evaluate(selected)
        ],
        hide_index=True,
        width="stretch",
    )
    with st.expander("Running configuration"):
        st.code(selected.config, language=None)
    st.code(
        compare(selected.device.golden, selected.config)[0]
        or "Matches golden configuration",
        language="diff",
    )
with compliance:
    st.subheader("Policy pass rates")
    rates = []
    for rule in RULES:
        results = [x for x in data["results"] if x.rule == rule]
        rates.append(
            {
                "id": rule.id,
                "rule": rule.description,
                "severity": rule.severity,
                "checks": len(results),
                "pass_rate": f"{sum(x.passed for x in results) / len(results):.1%}"
                if results
                else "N/A",
            }
        )
    st.dataframe(rates, hide_index=True, width="stretch")
    st.subheader("Lowest scores")
    st.dataframe(
        sorted(data["rows"], key=lambda r: r["score"])[:5],
        hide_index=True,
        width="stretch",
    )
with changes:
    st.subheader("Golden and previous snapshot differences")
    for change in data["changes"]:
        if not (change["diff"] or change["previous"]):
            continue
        with st.expander(change["host"] + " · " + change["summary"]):
            if change["first"]:
                st.caption("First observed · " + change["first"])
            st.code(change["diff"] or "Matches golden", language="diff")
            st.caption("Previous · " + change["change"])
            if change["previous"]:
                st.code(change["previous"], language="diff")
    if not any(x["diff"] for x in data["changes"]):
        st.success("All devices match golden configs.")
with remediation:
    st.subheader("Review proposed commands")
    st.warning(
        "Simulation only. Operational fixes assume a working link, reachable peer and staged firmware. Never paste this plan into production."
    )
    if data["plan"]:
        st.code(data["plan"], language=None)
        st.download_button("Download change plan", data["plan"], "netforge-plan.txt")
        signature = hashlib.sha256(
            (data["plan"] + str([(h, v[0][0]) for h, v in histories.items()])).encode()
        ).hexdigest()
        consent = st.checkbox(
            "I reviewed this plan and approve changes to the simulator only",
            key=signature,
        )
        if st.button("Apply to simulator", disabled=not consent, type="primary"):
            try:
                approve([h[0][1] for h in histories.values()], consent)
            except ValueError as exc:
                st.error(str(exc))
            else:
                st.session_state.before = len(data["failed"])
                st.rerun()
    else:
        st.success("No failed checks to remediate.")
