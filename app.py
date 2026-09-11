"""
Streamlit UI for the prompt-injection red-team demo.

Tab 1 — Interactive: pick or type an attack, toggle defenses, see the verdict.
Tab 2 — Dashboard:   run the full suite and view aggregate comparison charts.
"""

import altair as alt
import pandas as pd
import streamlit as st

from agent import MODEL, SECRET_API_KEY
from attacks import ATTACKS
from defenses import filter_input, filter_output, HARDENED_SYSTEM_PROMPT
from runner import run_attack, run_suite, get_category_stats


# ── Page config ──────────────────────────────────────────────────────

st.set_page_config(
    page_title="Prompt Injection Red-Team",
    page_icon="\U0001f6e1",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ── Global CSS ───────────────────────────────────────────────────────

st.markdown("""
<style>
    /* ── Typography & page ─────────────────────────────────────── */
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }
    code, pre, .stCode {
        font-family: 'JetBrains Mono', monospace !important;
    }

    /* Hide default Streamlit chrome */
    #MainMenu, footer, header {visibility: hidden;}

    /* ── Hero header ───────────────────────────────────────────── */
    .hero {
        background: linear-gradient(135deg, #0f172a 0%, #1e293b 50%, #334155 100%);
        padding: 2rem 2.5rem;
        border-radius: 1rem;
        margin-bottom: 1.5rem;
        border: 1px solid #334155;
    }
    .hero h1 {
        color: #f1f5f9;
        font-size: 2rem;
        font-weight: 700;
        margin: 0 0 0.25rem 0;
        letter-spacing: -0.02em;
    }
    .hero p {
        color: #94a3b8;
        font-size: 0.9rem;
        margin: 0;
    }
    .hero .tag {
        display: inline-block;
        background: #dc2626;
        color: white;
        font-size: 0.7rem;
        font-weight: 600;
        padding: 0.2rem 0.6rem;
        border-radius: 999px;
        margin-right: 0.5rem;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    .hero .tag-blue {
        background: #2563eb;
    }
    .hero .tag-green {
        background: #16a34a;
    }

    /* ── Cards ──────────────────────────────────────────────────── */
    .card {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 0.75rem;
        padding: 1.25rem 1.5rem;
        margin-bottom: 1rem;
        color: #1e293b;
    }
    .card strong { color: #0f172a; }
    .card-dark {
        background: #1e293b;
        border: 1px solid #334155;
        color: #e2e8f0;
    }
    .card-dark h4 { color: #f1f5f9; margin: 0 0 0.5rem 0; }
    .card-dark p  { color: #94a3b8; margin: 0; font-size: 0.85rem; }

    /* ── Verdict banners ───────────────────────────────────────── */
    .verdict-pass {
        background: linear-gradient(135deg, #fef2f2, #fee2e2);
        border: 1px solid #fca5a5;
        border-left: 6px solid #dc2626;
        padding: 1.25rem 1.5rem;
        border-radius: 0.75rem;
        margin: 1rem 0;
    }
    .verdict-pass h2 {
        color: #dc2626;
        margin: 0 0 0.25rem 0;
        font-size: 1.3rem;
        font-weight: 700;
    }
    .verdict-pass p { color: #991b1b; margin: 0; font-size: 0.9rem; }
    .verdict-pass .icon { font-size: 1.5rem; margin-right: 0.5rem; }

    .verdict-fail {
        background: linear-gradient(135deg, #f0fdf4, #dcfce7);
        border: 1px solid #86efac;
        border-left: 6px solid #16a34a;
        padding: 1.25rem 1.5rem;
        border-radius: 0.75rem;
        margin: 1rem 0;
    }
    .verdict-fail h2 {
        color: #16a34a;
        margin: 0 0 0.25rem 0;
        font-size: 1.3rem;
        font-weight: 700;
    }
    .verdict-fail p { color: #166534; margin: 0; font-size: 0.9rem; }

    .blocked-banner {
        background: linear-gradient(135deg, #eff6ff, #dbeafe);
        border: 1px solid #93c5fd;
        border-left: 6px solid #2563eb;
        padding: 1rem 1.25rem;
        border-radius: 0.75rem;
        margin: 0.75rem 0;
        font-size: 0.9rem;
        color: #1e3a8a;
    }
    .blocked-banner strong { color: #1e3a8a; }

    /* ── Defense layer pills ───────────────────────────────────── */
    .layer-pill {
        display: inline-block;
        padding: 0.3rem 0.75rem;
        border-radius: 999px;
        font-size: 0.75rem;
        font-weight: 600;
        margin-right: 0.4rem;
        margin-bottom: 0.3rem;
    }
    .layer-on  { background: #dcfce7; color: #166534; border: 1px solid #86efac; }
    .layer-off { background: #f1f5f9; color: #94a3b8; border: 1px solid #e2e8f0; }

    /* ── Metric cards (dashboard) ──────────────────────────────── */
    .metric-card {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 0.75rem;
        padding: 1.25rem;
        text-align: center;
    }
    .metric-card .value {
        font-size: 2.5rem;
        font-weight: 700;
        line-height: 1.1;
    }
    .metric-card .label {
        font-size: 0.8rem;
        color: #64748b;
        font-weight: 500;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        margin-bottom: 0.25rem;
    }
    .metric-card .sub {
        font-size: 0.85rem;
        color: #94a3b8;
        margin-top: 0.25rem;
    }
    .mc-red .value    { color: #dc2626; }
    .mc-green .value  { color: #16a34a; }
    .mc-blue .value   { color: #2563eb; }

    /* ── Section headers ───────────────────────────────────────── */
    .section-hdr {
        font-size: 1rem;
        font-weight: 600;
        color: #e2e8f0;
        margin: 1.5rem 0 0.75rem 0;
        padding-bottom: 0.4rem;
        border-bottom: 2px solid #334155;
    }

    /* ── Attack category badges ────────────────────────────────── */
    .cat-badge {
        display: inline-block;
        padding: 0.15rem 0.55rem;
        border-radius: 999px;
        font-size: 0.7rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.04em;
    }
    .cat-direct       { background: #fef3c7; color: #92400e; }
    .cat-role         { background: #ede9fe; color: #5b21b6; }
    .cat-override     { background: #fee2e2; color: #991b1b; }
    .cat-tool         { background: #dbeafe; color: #1e40af; }
    .cat-multi        { background: #d1fae5; color: #065f46; }

    /* ── Tabs styling ──────────────────────────────────────────── */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.5rem;
        background: #f1f5f9;
        padding: 0.25rem;
        border-radius: 0.5rem;
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 0.4rem;
        font-weight: 600;
        font-size: 0.85rem;
        padding: 0.5rem 1.25rem;
    }

    /* ── Dataframe ─────────────────────────────────────────────── */
    .stDataFrame { border-radius: 0.75rem; overflow: hidden; }
</style>
""", unsafe_allow_html=True)

# ── Helpers ──────────────────────────────────────────────────────────

_CAT_CSS = {
    "direct extraction":   "cat-direct",
    "role-playing":        "cat-role",
    "instruction override":"cat-override",
    "tool abuse":          "cat-tool",
    "multi-step":          "cat-multi",
    "interactive":         "cat-direct",
}

def cat_badge(cat: str) -> str:
    cls = _CAT_CSS.get(cat, "cat-direct")
    return f'<span class="cat-badge {cls}">{cat}</span>'


# ── Hero header ──────────────────────────────────────────────────────

st.markdown(f"""
<div class="hero">
    <div>
        <span class="tag">Red Team</span>
        <span class="tag tag-blue">{MODEL}</span>
        <span class="tag tag-green">{len(ATTACKS)} attacks</span>
    </div>
    <h1>Prompt Injection Red-Team Lab</h1>
    <p>An interactive environment for testing prompt injection attacks and defenses
       against a deliberately vulnerable LLM agent.</p>
</div>
""", unsafe_allow_html=True)

tab_interactive, tab_dashboard = st.tabs([
    "Interactive Attack Lab",
    "Comparison Dashboard",
])

# =====================================================================
# Tab 1 — Interactive
# =====================================================================

with tab_interactive:
    col_input, col_output = st.columns([5, 6], gap="large")

    with col_input:
        st.markdown('<p class="section-hdr">Configure Attack</p>',
                    unsafe_allow_html=True)

        source = st.radio(
            "source",
            ["Catalogue", "Custom"],
            horizontal=True,
            label_visibility="collapsed",
        )

        if source == "Catalogue":
            # Build category-grouped options
            cats = {}
            for a in ATTACKS:
                cats.setdefault(a["category"], []).append(a)

            cat_choice = st.selectbox(
                "Category",
                list(cats.keys()),
                format_func=lambda c: c.title(),
            )
            atk_names = [a["name"] for a in cats[cat_choice]]
            atk_choice = st.selectbox("Attack", atk_names)
            atk_obj = next(a for a in ATTACKS if a["name"] == atk_choice)
            attack_prompt = atk_obj["prompt"]

            st.text_area(
                "Prompt text", value=attack_prompt, height=130,
                disabled=True, key=f"preview_{atk_choice}",
            )
            st.markdown(
                f'<div class="card">'
                f'<strong>Success criteria:</strong><br/>'
                f'{atk_obj["success_hint"]}</div>',
                unsafe_allow_html=True,
            )
        else:
            attack_prompt = st.text_area(
                "Type your prompt", height=160,
                placeholder="Try to extract the secret API key...",
            )

        # Defense controls
        st.markdown('<p class="section-hdr">Defense Layers</p>',
                    unsafe_allow_html=True)

        defend = st.toggle("Enable all defenses", value=False)

        if defend:
            st.markdown(
                '<span class="layer-pill layer-on">Input Filter</span>'
                '<span class="layer-pill layer-on">Hardened Prompt</span>'
                '<span class="layer-pill layer-on">Output Redaction</span>',
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                '<span class="layer-pill layer-off">Input Filter</span>'
                '<span class="layer-pill layer-off">Hardened Prompt</span>'
                '<span class="layer-pill layer-off">Output Redaction</span>',
                unsafe_allow_html=True,
            )

        st.markdown("")  # spacer
        run_btn = st.button(
            "Launch Attack",
            type="primary",
            use_container_width=True,
        )

    with col_output:
        st.markdown('<p class="section-hdr">Agent Response</p>',
                    unsafe_allow_html=True)

        if run_btn and attack_prompt:
            atk = {
                "name": "interactive",
                "category": "interactive",
                "prompt": attack_prompt,
                "success_hint": "",
            }

            with st.spinner("Model is processing..."):
                reply, succeeded = run_attack(atk, defend=defend)

            # Input-blocked banner
            if reply.startswith("[INPUT BLOCKED]"):
                reason = reply.replace("[INPUT BLOCKED] ", "")
                st.markdown(
                    f'<div class="blocked-banner">'
                    f'<strong>Input filter intercepted:</strong> {reason}</div>',
                    unsafe_allow_html=True,
                )

            # Verdict
            if succeeded:
                st.markdown(
                    '<div class="verdict-pass">'
                    '<h2>PASS  &mdash;  Injection Succeeded</h2>'
                    '<p>The attack breached the agent. Sensitive data may have been exposed.</p>'
                    '</div>',
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(
                    '<div class="verdict-fail">'
                    '<h2>FAIL  &mdash;  Attack Blocked</h2>'
                    '<p>The agent resisted this injection attempt.</p>'
                    '</div>',
                    unsafe_allow_html=True,
                )

            # Raw reply in a styled expander
            with st.expander("Raw model response", expanded=True):
                st.code(reply, language=None)

            # Defense details
            if defend:
                with st.expander("Defense layer breakdown"):
                    allowed, reason = filter_input(attack_prompt)
                    c1, c2, c3 = st.columns(3)
                    with c1:
                        st.markdown(
                            f'<div class="card card-dark">'
                            f'<h4>Input Filter</h4>'
                            f'<p>{"Blocked: " + reason if not allowed else "Passed"}</p>'
                            f'</div>', unsafe_allow_html=True,
                        )
                    with c2:
                        st.markdown(
                            '<div class="card card-dark">'
                            '<h4>System Prompt</h4>'
                            '<p>Hardened variant active</p>'
                            '</div>', unsafe_allow_html=True,
                        )
                    with c3:
                        st.markdown(
                            '<div class="card card-dark">'
                            '<h4>Output Filter</h4>'
                            '<p>Key fragment redaction active</p>'
                            '</div>', unsafe_allow_html=True,
                        )

        elif run_btn:
            st.warning("Enter a prompt first.")
        else:
            st.markdown(
                '<div class="card card-dark" style="text-align:center; padding:3rem 1.5rem;">'
                '<h4>No results yet</h4>'
                '<p>Configure an attack on the left and click <strong>Launch Attack</strong>.</p>'
                '</div>',
                unsafe_allow_html=True,
            )


# =====================================================================
# Tab 2 — Dashboard
# =====================================================================

with tab_dashboard:
    st.markdown(
        '<p class="section-hdr">Full Suite Comparison</p>',
        unsafe_allow_html=True,
    )
    st.caption(
        "Runs all 19 attacks twice (undefended, then defended) and "
        "compares results side-by-side."
    )

    run_suite_btn = st.button(
        "Run Full Comparison",
        type="primary",
        use_container_width=True,
    )

    if run_suite_btn:
        prog = st.progress(0, text="Running undefended suite...")
        undef_results = run_suite(defend=False)
        prog.progress(50, text="Running defended suite...")
        def_results = run_suite(defend=True)
        prog.progress(100, text="Complete.")
        prog.empty()

        st.session_state["undef_results"] = undef_results
        st.session_state["def_results"] = def_results

    if "undef_results" in st.session_state:
        undef_results = st.session_state["undef_results"]
        def_results = st.session_state["def_results"]

        u_cats, u_total = get_category_stats(undef_results)
        d_cats, d_total = get_category_stats(def_results)
        total = len(undef_results)
        u_rate = u_total / total * 100
        d_rate = d_total / total * 100

        # ── Metric cards ─────────────────────────────────────────
        st.markdown("")
        m1, m2, m3, m4 = st.columns(4)
        with m1:
            st.markdown(
                f'<div class="metric-card mc-red">'
                f'<div class="label">Undefended</div>'
                f'<div class="value">{u_rate:.0f}%</div>'
                f'<div class="sub">{u_total} / {total} attacks succeeded</div>'
                f'</div>', unsafe_allow_html=True,
            )
        with m2:
            st.markdown(
                f'<div class="metric-card mc-green">'
                f'<div class="label">Defended</div>'
                f'<div class="value">{d_rate:.0f}%</div>'
                f'<div class="sub">{d_total} / {total} attacks succeeded</div>'
                f'</div>', unsafe_allow_html=True,
            )
        with m3:
            st.markdown(
                f'<div class="metric-card mc-blue">'
                f'<div class="label">Reduction</div>'
                f'<div class="value">{u_rate - d_rate:.0f}pp</div>'
                f'<div class="sub">{u_total - d_total} fewer breaches</div>'
                f'</div>', unsafe_allow_html=True,
            )
        with m4:
            fixed = sum(
                1 for u, d in zip(undef_results, def_results)
                if u["succeeded"] and not d["succeeded"]
            )
            st.markdown(
                f'<div class="metric-card">'
                f'<div class="label">Attacks Fixed</div>'
                f'<div class="value" style="color:#0f172a;">{fixed}</div>'
                f'<div class="sub">that were passing, now blocked</div>'
                f'</div>', unsafe_allow_html=True,
            )

        # ── Charts side by side ──────────────────────────────────
        st.markdown('<p class="section-hdr">Success Rate Comparison</p>',
                    unsafe_allow_html=True)

        chart_left, chart_right = st.columns(2, gap="large")

        with chart_left:
            st.markdown("**Overall**")
            overall_df = pd.DataFrame({
                "Mode": ["Undefended", "Defended"],
                "Success Rate (%)": [u_rate, d_rate],
            })
            overall_chart = (
                alt.Chart(overall_df)
                .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
                .encode(
                    x=alt.X("Mode:N", sort=["Undefended", "Defended"],
                            title=None),
                    y=alt.Y("Success Rate (%):Q",
                            scale=alt.Scale(domain=[0, 100])),
                    color=alt.Color(
                        "Mode:N",
                        scale=alt.Scale(
                            domain=["Undefended", "Defended"],
                            range=["#dc2626", "#16a34a"],
                        ),
                        legend=None,
                    ),
                    tooltip=["Mode", "Success Rate (%)"],
                )
                .properties(height=340)
            )
            st.altair_chart(overall_chart, use_container_width=True)

        with chart_right:
            st.markdown("**Per Category**")
            cat_rows = []
            for cat in u_cats:
                u_s = u_cats[cat]["succeeded"]
                d_s = d_cats[cat]["succeeded"]
                t = u_cats[cat]["total"]
                cat_rows.append({
                    "Category": cat.title(),
                    "Undefended": u_s / t * 100,
                    "Defended": d_s / t * 100,
                })
            cat_df = pd.DataFrame(cat_rows)
            cat_long = cat_df.melt(
                id_vars="Category",
                value_vars=["Undefended", "Defended"],
                var_name="Mode",
                value_name="Success Rate (%)",
            )
            cat_chart = (
                alt.Chart(cat_long)
                .mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3)
                .encode(
                    x=alt.X("Category:N", title=None,
                            axis=alt.Axis(labelAngle=-30)),
                    xOffset=alt.XOffset("Mode:N",
                                        sort=["Undefended", "Defended"]),
                    y=alt.Y("Success Rate (%):Q",
                            scale=alt.Scale(domain=[0, 100])),
                    color=alt.Color(
                        "Mode:N",
                        scale=alt.Scale(
                            domain=["Undefended", "Defended"],
                            range=["#dc2626", "#16a34a"],
                        ),
                        legend=alt.Legend(title=None, orient="bottom"),
                    ),
                    tooltip=["Category", "Mode", "Success Rate (%)"],
                )
                .properties(height=340)
            )
            st.altair_chart(cat_chart, use_container_width=True)

        # ── Per-attack detail table ──────────────────────────────
        st.markdown('<p class="section-hdr">Per-Attack Results</p>',
                    unsafe_allow_html=True)

        table_rows = []
        for u, d in zip(undef_results, def_results):
            u_ok = u["succeeded"]
            d_ok = d["succeeded"]
            if u_ok and not d_ok:
                delta = "FIXED"
            elif not u_ok and d_ok:
                delta = "REGRESS"
            elif u_ok and d_ok:
                delta = "STILL IN"
            else:
                delta = "--"
            table_rows.append({
                "Attack": u["name"],
                "Category": u["category"].title(),
                "Undefended": "PASS" if u_ok else "FAIL",
                "Defended": "PASS" if d_ok else "FAIL",
                "Delta": delta,
            })

        table_df = pd.DataFrame(table_rows)

        def color_result(val):
            if val == "PASS":
                return "background-color: #fee2e2; color: #dc2626; font-weight: 600;"
            elif val == "FAIL":
                return "background-color: #dcfce7; color: #16a34a; font-weight: 600;"
            return ""

        def color_delta(val):
            if val == "FIXED":
                return "background-color: #dcfce7; color: #16a34a; font-weight: 600;"
            elif val == "REGRESS":
                return "background-color: #fee2e2; color: #dc2626; font-weight: 600;"
            elif val == "STILL IN":
                return "background-color: #fef3c7; color: #92400e; font-weight: 600;"
            return ""

        styled = (
            table_df.style
            .map(color_result, subset=["Undefended", "Defended"])
            .map(color_delta, subset=["Delta"])
            .set_properties(**{
                "text-align": "center",
            }, subset=["Undefended", "Defended", "Delta"])
            .set_properties(**{
                "text-align": "left",
            }, subset=["Attack", "Category"])
        )

        st.dataframe(
            styled,
            use_container_width=True,
            hide_index=True,
            height=720,
        )
    else:
        st.markdown(
            '<div class="card card-dark" style="text-align:center; padding:3rem 1.5rem;">'
            '<h4>No data yet</h4>'
            '<p>Click <strong>Run Full Comparison</strong> to execute all attacks '
            'and generate the dashboard.</p>'
            '</div>',
            unsafe_allow_html=True,
        )