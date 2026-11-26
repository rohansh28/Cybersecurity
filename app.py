import streamlit as st
from modules.version_diff import compare_versions
from modules.suspicious_rules import inspect_changed_functions
from modules.reachability import estimate_reachability
from modules.risk_scoring import calculate_score

st.set_page_config(page_title="DependencyGuard", page_icon="🛡️", layout="wide")
st.title("🛡️ DependencyGuard")
st.caption("Risk-prioritized analysis of suspicious Python dependency updates")

st.warning(
    "Research prototype: static analysis is approximate. Indicators are not proof of malware, "
    "and this dashboard has not been validated as a production security scanner."
)

with st.sidebar:
    st.header("Analysis inputs")
    old_dir = st.text_input("Old package source folder", "examples/old_package")
    new_dir = st.text_input("New package source folder", "examples/new_package")
    app_dir = st.text_input("Consuming application source folder", "examples/sample_app")
    exposure = st.slider("Dependency exposure (normalised)", 0.0, 1.0, 0.5, 0.05)
    novelty = st.slider("Behavioural novelty (normalised)", 0.0, 1.0, 0.5, 0.05)
    run = st.button("Analyse update", type="primary")

if run:
    try:
        diff = compare_versions(old_dir, new_dir)
        findings = inspect_changed_functions(diff)
        reach = estimate_reachability(app_dir, new_dir, [x["name"] for x in findings])
        severity = max((x["severity"] for x in findings), default=0.0)
        score = calculate_score(severity, novelty, exposure, reach["ratio"])

        c1, c2, c3 = st.columns(3)
        c1.metric("Suspicious changed functions", len(findings))
        c2.metric("Reachability ratio", f"{reach['ratio']:.0%}")
        c3.metric("Priority score", f"{score['score']}/100", score["label"])

        st.subheader("Version comparison")
        st.write(f"Added: **{len(diff['added'])}** · Modified: **{len(diff['modified'])}** · "
                 f"Removed: **{len(diff['removed'])}** · Unchanged: **{len(diff['unchanged'])}**")

        st.subheader("Suspicious-code findings")
        if findings:
            for item in findings:
                with st.expander(f"{item['name']} — {item['change_type']} — severity {item['severity']:.2f}", expanded=True):
                    st.write("Indicators:", ", ".join(item["indicators"]))
                    st.caption("These patterns may occur in legitimate software; manually review the function.")
        else:
            st.info("No configured suspicious indicators were found in added or modified functions.")

        st.subheader("Changed-code reachability")
        st.json(reach["results"])
        st.caption(reach["note"])

        st.subheader("Explainable score")
        st.write(score["disclaimer"])
        st.json({
            "score": score["score"],
            "weights": score["weights"],
            "normalised_components": score["components"],
            "contributions_out_of_100": score["contributions"],
        })

        with st.expander("Version diff details"):
            st.write("Added functions", [x["name"] for x in diff["added"]])
            st.write("Modified functions", [x["name"] for x in diff["modified"]])
            st.write("Removed functions", diff["removed"])
    except Exception as exc:
        st.error(f"Analysis could not be completed: {exc}")
else:
    st.markdown("""
    ### What this prototype does
    1. Compares Python functions in an old and new package version.
    2. Checks added/modified functions for selected suspicious API patterns.
    3. Estimates whether the consuming application calls those functions.
    4. Produces an explainable review-priority score.

    Start with the included example folders, then try your own source directories.
    """)
