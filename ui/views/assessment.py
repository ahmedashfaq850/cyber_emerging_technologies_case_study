"""One assessment: what the agents found, what the owner must answer, and the
human review and decision. Buttons appear only when the API says the caller may
act (``capabilities``); the API re-checks every action."""

from __future__ import annotations

from typing import Any

import streamlit as st

from ui.components.widgets import badge, call, kpi_row, label, page_header
from ui.core import session

STATUSES = ["COMPLIANT", "PARTIALLY_COMPLIANT", "NON_COMPLIANT", "UNKNOWN", "NOT_APPLICABLE"]
STAGES = {"queued": "Queued", "prepare": "Preparing sanitised sources", "understanding": "Understanding the use case",
          "specialists": "Specialist agents assessing controls", "evidence_gap": "Checking evidence and gaps",
          "risk": "Scoring risk", "report": "Writing the report"}


def _resolve() -> int | None:
    qp = st.query_params
    client = session.api()
    if qp.get("assessment"):
        return int(qp["assessment"])
    if qp.get("project"):
        project = call(client.get, f"/projects/{qp['project']}")
        if project is None:
            return None
        if not project.get("current_assessment_id"):
            st.info(f"**{project['ref']} {project['project_name']}** is a {label(project['status']).lower()} "
                    "with no assessment yet. Finish and submit it from *New assessment*.")
            if project.get("is_mine") and project["status"] == "DRAFT" and st.button("Continue this draft"):
                st.session_state["draft_project"] = project["id"]
                st.switch_page(st.session_state["_pages"]["new"])
            return None
        return int(project["current_assessment_id"])
    st.info("Open an assessment from the dashboard or the project list.")
    return None


@st.fragment(run_every="3s")
def _progress(aid: int) -> None:
    a = call(session.api().get, f"/assessments/{aid}")
    if a is None:
        return
    if a["status"] != "ANALYSING":
        st.rerun()
    stage = (a.get("progress") or {}).get("stage", "queued")
    order = list(STAGES)
    pct = (order.index(stage) + 1) / (len(order) + 1) if stage in order else 0.1
    st.progress(pct, text=f"🤖 {STAGES.get(stage, stage)}...")
    if stage == "specialists":
        st.caption("Running: " + ", ".join(a["progress"].get("agents") or []))


def render() -> None:
    aid = _resolve()
    if aid is None:
        return
    client = session.api()
    a = call(client.get, f"/assessments/{aid}")
    if a is None:
        return
    caps = a["capabilities"]
    p = a["project"]
    page_header(f"{p['ref']} · {p['name']}", f"{a['ref']} · {p['department'].replace('_', ' ')} · submitted by "
                f"{p['submitted_by']}", "🛡️")
    latest = a.get("latest") or {}
    st.markdown(f"Status {badge(a['status'])}"
                + (f" · Risk {badge(latest['risk_level'])} **{latest['risk_score']}**/100" if latest.get("risk_level")
                   else "")
                + (f" · Version {a['current_version']}" if a["current_version"] else ""))
    if a["status"] == "ANALYSING":
        _progress(aid)
    if a["status"] == "FAILED":
        st.error(f"The assessment failed: {a.get('error') or 'unknown error'}")
        if caps["retry"] and st.button("Retry from last checkpoint", type="primary"):
            call(client.post, f"/assessments/{aid}/retry", success="Retrying")
            st.rerun()

    detail = None
    if caps["read_findings"] and a["current_version"]:
        detail = call(client.get, f"/assessments/{aid}/versions/{a['current_version']}")
    elif caps["break_glass"] and a["current_version"]:
        st.warning("Findings are restricted to the project owner and assigned reviewers. Break-glass access is "
                   "logged and the approver is notified.")
        with st.form("break_glass"):
            reason = st.text_input("Reason (incident or ticket reference, min. 20 characters)")
            if st.form_submit_button("Break-glass read"):
                detail = call(client.post, f"/assessments/{aid}/break-glass", {"reason": reason})
    if detail is None:
        if a["current_version"] == 0 and a["status"] != "FAILED":
            st.caption("The first version will appear here when the analysis finishes.")
        return

    tabs = st.tabs(["Overview", "Controls", f"Questions{' ❗' if caps['answer_questions'] else ''}",
                    f"Review & decision{' ❗' if caps['security_review'] or caps['decide'] else ''}",
                    "History & agents", "Export"])
    with tabs[0]:
        _overview(detail)
    with tabs[1]:
        _controls(aid, detail, caps)
    with tabs[2]:
        _questions(aid, caps)
    with tabs[3]:
        _review(aid, a, detail, caps)
    with tabs[4]:
        _history(aid, a)
    with tabs[5]:
        _export(aid, a, caps)


def _overview(d: dict[str, Any]) -> None:
    counts = d["status_counts"]
    kpi_row([("Overall risk", f"{d['risk_level']} · {d['risk_score']}", "score = (D+B+A+E)/16 x 100; floors and "
              "escalations applied by the risk engine"),
             ("Compliant", counts.get("COMPLIANT", 0), None),
             ("Partial / non-compliant", counts.get("PARTIALLY_COMPLIANT", 0) + counts.get("NON_COMPLIANT", 0), None),
             ("Unknown", counts.get("UNKNOWN", 0), "Missing evidence is never treated as compliant"),
             ("Completeness", f"{round(d['completeness'] * 100)}%", "Share of applicable controls with evidence")])
    if d["blocking"]:
        st.error("⛔ ESC-004 - approval blocked by critical non-compliant findings: " + ", ".join(d["blocking"]))
    for e in d["escalations"]:
        if e["id"] != "ESC-004":
            st.warning(f"**{e['id']}** {e['text']}")
    rep = d.get("report") or {}
    st.markdown("#### Executive summary")
    st.markdown(rep.get("executive_summary") or "-")
    c1, c2 = st.columns(2)
    with c1:
        if rep.get("key_risks"):
            st.markdown("**Key risks**\n" + "\n".join(f"- {x}" for x in rep["key_risks"]))
        if rep.get("deployment_prerequisites"):
            st.markdown("**Before deployment**\n" + "\n".join(f"- {x}" for x in rep["deployment_prerequisites"]))
    with c2:
        dims = d["risk_dimensions"]
        rows = [{"Dimension": dims[k]["name"], "Level": dims[k]["level"], "Agent proposed": dims[k]["proposed"],
                 "Floor rule": dims[k]["floor_reason"] or "-", "Agent reason": dims[k]["agent_reason"]}
                for k in ("D", "B", "A", "E") if k in dims]
        st.dataframe(rows, hide_index=True, width="stretch")
        st.caption(f"Risk method {dims.get('method', '')} · band {dims.get('band', '')}")
    if d["remediation"]:
        st.markdown("#### Remediation plan")
        st.dataframe([{"Priority": r["priority"], "Control": r["policy_code"] or "-", "Action": r["action"],
                       "Source": r["source"]} for r in d["remediation"]], hide_index=True, width="stretch")
    if d.get("contradictions"):
        st.markdown("#### Contradictions found")
        for c in d["contradictions"]:
            st.markdown(f"- **{c['policy_code']}** {c['explanation']}")
    with st.expander("What the system understood (profile with verified quotes)"):
        prof = {k: v for k, v in d["profile"].items() if k not in ("facts",)}
        st.json(prof, expanded=False)
        for f in d["profile"].get("facts", []):
            st.markdown(f"- **{f['topic']}**: {f['statement']}  \n  > {f['quote']} `{f['source_ref']}`")
    with st.expander("Agent routing (orchestrator rules)"):
        st.markdown("\n".join(f"- {r}" for r in d["plan"].get("rules_fired", [])))
        for agent, why in d["plan"].get("skipped", {}).items():
            st.markdown(f"- skipped **{agent}**: {why}")
    if rep.get("assumptions"):
        st.caption("Assumptions: " + " · ".join(rep["assumptions"]))


def _controls(aid: int, d: dict[str, Any], caps: dict[str, bool]) -> None:
    c1, c2 = st.columns([1, 2])
    scope = c1.segmented_control("Controls", ["All", "Core AI-001..008", "Extensions"], default="All")
    show = c2.multiselect("Status", STATUSES, default=STATUSES, format_func=label)
    findings = [f for f in d["findings"] if f["effective_status"] in show and (
        scope in (None, "All") or (scope.startswith("Core") and f["category"] == "core")
        or (scope == "Extensions" and f["category"] == "extension"))]
    st.dataframe([{"Control": f["policy_code"], "Status": label(f["effective_status"]),
                   "Override": "yes" if f["overridden"] else "", "Severity": f["severity"],
                   "Confidence": f["confidence"], "Coverage": f"{round(f['coverage'] * 100)}%",
                   "Gaps": ", ".join(f["gaps"]), "Agent": f["agent"]} for f in findings],
                 hide_index=True, width="stretch")
    for f in findings:
        title = f"{f['policy_code']} · {label(f['effective_status'])}" + (" (override)" if f["overridden"] else "")
        with st.expander(title):
            st.markdown(f"{badge(f['effective_status'])} {badge(f['severity'])} confidence **{f['confidence']}** · "
                        f"agent proposed {badge(f['proposed_status'])} · rule `{f['rule']}`")
            st.markdown(f["description"])
            verified = [e for e in f["evidence"] if e["status"] == "verified"]
            for e in verified:
                icon = "🔴" if e["type"] == "violation" else "🟢"
                st.markdown(f"{icon} > {e['quote']}  \n:gray[{e['source']} · {e['key'] or '-'}]")
            rejected = [e for e in f["evidence"] if e["status"] != "verified"]
            if rejected:
                st.caption(f"{len(rejected)} quote(s) rejected by the verifier (not found in the submission).")
            if f["gaps"]:
                st.markdown("**Missing evidence:** " + ", ".join(f"`{g}`" for g in f["gaps"]))
            if f["recommendation"]:
                st.markdown(f"**Recommendation:** {f['recommendation']}")
            if f["citations"]:
                st.caption("Policy sources: " + ", ".join(f["citations"]))
            for o in f["overrides"]:
                st.info(f"Override → {label(o['proposed_status'])} by {o['proposed_by']}: {o['justification']}  \n"
                        f"Decision: **{o['decision']}**" + (f" by {o['decided_by']} - {o['decision_comment']}"
                                                            if o["decided_by"] else ""))
                if o["decision"] == "pending" and caps["decide_override"]:
                    _decide_override(aid, o)
            if caps["propose_override"] and not any(o["decision"] == "pending" for o in f["overrides"]):
                with st.popover("Propose override"), st.form(f"ov_{f['id']}"):
                    new = st.selectbox("New status", [s for s in STATUSES if s != f["status"]], format_func=label)
                    why = st.text_area("Justification (min. 20 characters)")
                    if st.form_submit_button("Propose") and call(
                            session.api().post, f"/assessments/{aid}/overrides",
                            {"finding_id": f["id"], "proposed_status": new, "justification": why},
                            success="Override proposed"):
                        st.rerun()


def _decide_override(aid: int, o: dict[str, Any]) -> None:
    with st.form(f"ovd_{o['id']}"):
        decision = st.radio("Decision", ["accepted", "rejected"], horizontal=True)
        comment = st.text_input("Comment")
        if st.form_submit_button("Record decision") and call(
                session.api().post, f"/assessments/{aid}/overrides/{o['id']}/decision",
                {"decision": decision, "comment": comment}, success="Recorded"):
            st.rerun()


def _questions(aid: int, caps: dict[str, bool]) -> None:
    qs = call(session.api().get, f"/assessments/{aid}/clarifications") or []
    if not qs:
        st.caption("No clarification questions.")
        return
    pending = [q for q in qs if q["status"] == "pending"]
    if caps["answer_questions"] and pending:
        st.info("The analyst team needs more information. Choose the answer that is true today - answers become "
                "evidence. Unanswered questions stay as gaps.")
        with st.form("answers"):
            answers = []
            for q in pending:
                st.markdown(f"**{', '.join(q['policy_codes'])}** {q['question']}  \n:gray[{q['rationale'] or ''} · "
                            f"asked by {q['requested_by']}]")
                opts = [o["text"] for o in q["options"]]
                if opts:
                    choice = st.radio("Answer", ["(skip)", *opts, "Other"], key=f"q_{q['id']}",
                                      label_visibility="collapsed")
                    other = st.text_input("Other", key=f"qo_{q['id']}", label_visibility="collapsed",
                                          placeholder="If Other: describe") if choice == "Other" else ""
                    if choice == "Other" and other.strip():
                        answers.append({"id": q["id"], "response": f"Other: {other.strip()}"})
                    elif choice not in ("(skip)", "Other"):
                        answers.append({"id": q["id"], "response": choice})
                else:
                    text = st.text_area("Answer", key=f"q_{q['id']}", label_visibility="collapsed")
                    if text.strip():
                        answers.append({"id": q["id"], "response": text.strip()})
                st.divider()
            if st.form_submit_button("Submit answers and continue", type="primary"):
                out = call(session.api().post, f"/assessments/{aid}/clarifications/answers",
                           {"answers": answers, "finish": True}, success="Answers submitted")
                if out:
                    st.rerun()
    rows = [{"Round": q["round"], "Controls": ", ".join(q["policy_codes"]), "Question": q["question"],
             "Asked by": q["requested_by"], "Status": q["status"], "Answer": q["response"] or ""} for q in qs]
    st.dataframe(rows, hide_index=True, width="stretch")


def _review(aid: int, a: dict[str, Any], d: dict[str, Any], caps: dict[str, bool]) -> None:
    client = session.api()
    if caps["security_review"]:
        with st.container(border=True):
            st.markdown("#### Security review")
            with st.form("security_review"):
                rec = st.selectbox("Recommendation to the approver", ["approve_with_conditions", "approve", "reject"],
                                   format_func=lambda x: x.replace("_", " ").capitalize())
                comments = st.text_area("Review notes (min. 10 characters)")
                c1, c2 = st.columns(2)
                complete = c1.form_submit_button("Complete review → governance", type="primary")
                rerun = c2.form_submit_button("Re-run the analysis")
            if complete and call(client.post, f"/assessments/{aid}/security-review",
                                 {"action": "complete", "comments": comments, "recommendation": rec},
                                 success="Sent to the governance approver"):
                st.rerun()
            if rerun and call(client.post, f"/assessments/{aid}/security-review",
                              {"action": "rerun", "comments": comments or "Re-run requested."}, success="Re-running"):
                st.rerun()
    if caps["decide"]:
        with st.container(border=True):
            st.markdown("#### Governance decision")
            if d["blocking"]:
                st.error("ESC-004: approval is blocked by " + ", ".join(d["blocking"]))
            with st.form("decision"):
                decision = st.radio("Decision", ["approve_with_conditions", "approve", "reject", "further_review"],
                                    format_func=lambda x: x.replace("_", " ").capitalize(), horizontal=True)
                conditions = st.text_area("Conditions (one per line)")
                comments = st.text_area("Rationale (min. 10 characters)")
                if st.form_submit_button("Record decision", type="primary") and call(
                        client.post, f"/assessments/{aid}/decision",
                        {"decision": decision, "comments": comments,
                         "conditions": [c.strip() for c in conditions.splitlines() if c.strip()]},
                        success="Decision recorded"):
                    st.rerun()
    if caps["request_info"]:
        with st.expander("Request more information from the owner"), st.form("request_info"):
            q = st.text_area("Question")
            codes = st.multiselect("Controls", [f["policy_code"] for f in d["findings"]])
            if st.form_submit_button("Send question") and call(
                    client.post, f"/assessments/{aid}/request-info",
                    {"questions": [{"question": q, "policy_codes": codes}]}, success="Question sent"):
                st.rerun()
    if caps["add_remediation"]:
        with st.expander("Add a remediation action"), st.form("remediation"):
            code = st.selectbox("Control", ["", *[f["policy_code"] for f in d["findings"]]])
            action = st.text_input("Action")
            prio = st.radio("Priority", ["P1", "P2", "P3"], horizontal=True)
            if st.form_submit_button("Add") and call(
                    client.post, f"/assessments/{aid}/remediation",
                    {"policy_code": code or None, "action": action, "priority": prio}, success="Added"):
                st.rerun()
    if caps["comment"]:
        with st.expander("Comment"), st.form("comment", clear_on_submit=True):
            text = st.text_area("Comment")
            code = st.selectbox("About control (optional)", ["", *[f["policy_code"] for f in d["findings"]]])
            if st.form_submit_button("Post") and call(client.post, f"/assessments/{aid}/comments",
                                                      {"comment": text, "policy_code": code or None},
                                                      success="Posted"):
                st.rerun()
    if not any(caps[k] for k in ("security_review", "decide", "request_info", "add_remediation", "comment")):
        st.caption(f"No review action is open for you while the assessment is {label(a['status']).lower()}.")
    reviews = call(client.get, f"/assessments/{aid}/reviews") or []
    if reviews:
        st.markdown("#### Review history")
        st.dataframe([{"When": r["at"][:16].replace("T", " "), "Who": r["reviewer"], "Role": r["role"],
                       "Type": r["type"], "Decision": r["decision"] or "", "Comments": r["comments"] or "",
                       "Conditions": "; ".join(r["conditions"])} for r in reviews], hide_index=True, width="stretch")


def _history(aid: int, a: dict[str, Any]) -> None:
    client = session.api()
    versions = call(client.get, f"/assessments/{aid}/versions") or []
    st.dataframe([{"Version": v["version"], "Trigger": v["trigger"], "Risk": f"{v['risk_level']} {v['risk_score']}",
                   "Completeness": f"{round(v['completeness'] * 100)}%",
                   **{label(s): v["status_counts"].get(s, 0) for s in STATUSES},
                   "Completed": (v["completed_at"] or "")[:16].replace("T", " ")} for v in versions],
                 hide_index=True, width="stretch")
    if len(versions) >= 2:
        c1, c2 = st.columns(2)
        nums = [v["version"] for v in versions]
        left = c1.selectbox("Compare", nums, index=1)
        right = c2.selectbox("with", nums, index=0)
        if left != right:
            lv = call(client.get, f"/assessments/{aid}/versions/{left}")
            rv = call(client.get, f"/assessments/{aid}/versions/{right}")
            if lv and rv:
                lmap = {f["policy_code"]: f["effective_status"] for f in lv["findings"]}
                changes = [{"Control": f["policy_code"], f"v{left}": label(lmap.get(f["policy_code"])),
                            f"v{right}": label(f["effective_status"])}
                           for f in rv["findings"] if lmap.get(f["policy_code"]) != f["effective_status"]]
                st.dataframe(changes, hide_index=True, width="stretch") if changes else st.caption("No changes.")
    st.markdown("#### Agent executions")
    ex = call(client.get, f"/assessments/{aid}/executions") or []
    st.dataframe([{"v": e["version"], "Agent": e["agent"], "Status": e["status"], "Model": e["model"],
                   "Prompt": e["prompt"] or "", "Tokens in/out": f"{e['input_tokens'] or 0}/{e['output_tokens'] or 0}",
                   "ms": e["duration_ms"], "Retries": e["retries"],
                   "Validation": ", ".join(f"{k}={v}" for k, v in (e["validation"] or {}).items()
                                           if k != "attempt_errors"),
                   "Trace": (e["trace_id"] or "")[:12]} for e in ex], hide_index=True, width="stretch")


def _export(aid: int, a: dict[str, Any], caps: dict[str, bool]) -> None:
    if not caps["export"]:
        st.caption("You may not export this report.")
        return
    client = session.api()
    st.caption("Exports are generated from the stored, immutable version and recorded in the audit trail.")
    c1, c2, c3 = st.columns(3)
    for col, fmt, mime in ((c1, "pdf", "application/pdf"), (c2, "md", "text/markdown"),
                           (c3, "json", "application/json")):
        if col.button(f"Prepare {fmt.upper()}", key=f"prep_{fmt}", width="stretch"):
            data = call(client.get_bytes, f"/assessments/{aid}/report", format=fmt)
            if data is not None:
                st.session_state[f"export_{aid}_{fmt}"] = data
        data = st.session_state.get(f"export_{aid}_{fmt}")
        if data:
            col.download_button(f"Download {fmt.upper()}", data, file_name=f"{a['ref']}-v{a['current_version']}.{fmt}",
                                mime=mime, width="stretch", key=f"dl_{fmt}")
