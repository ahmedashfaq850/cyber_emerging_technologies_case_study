"""DeepEval of one live assessment.

The judge is the catalogue evaluator profile (Claude Sonnet via OpenRouter), which is
not the model that wrote the findings. Scores a stored version; it does not start a run.

    uv run python scripts/eval_live.py              # latest scenario A for ahmed.owner
    uv run python scripts/eval_live.py <assessment_id>
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("DEEPEVAL_TELEMETRY_OPT_OUT", "1")

import httpx
from deepeval.metrics import GEval
from deepeval.models import DeepEvalBaseLLM
from deepeval.test_case import LLMTestCase, SingleTurnParams
from openai import OpenAI

from app.shared.catalogue import get_catalogue
from app.shared.config import get_settings

CORE = tuple(f"AI-{n:03d}" for n in range(1, 9))


class OpenRouterJudge(DeepEvalBaseLLM):
    """JSON-only judge. Log-probs are unsupported, so G-Eval uses the schema fallback."""

    def __init__(self) -> None:
        profile = get_catalogue().catalogue.model_profiles["evaluator"]
        self._model_name = profile.model
        super().__init__(model=self._model_name)

    def load_model(self) -> OpenAI:
        settings = get_settings()
        if not settings.llm_configured:
            raise SystemExit("OPENROUTER_API_KEY is not set.")
        return OpenAI(
            base_url=settings.openrouter_base_url,
            api_key=settings.openrouter_api_key.get_secret_value() if settings.openrouter_api_key else None,
            timeout=settings.llm_timeout_seconds,
        )

    def generate(self, prompt: str, schema=None, **kwargs: object) -> str:
        content = prompt
        if schema is not None:
            content += "\n\nReply with one JSON object matching this schema and nothing else:\n"
            content += json.dumps(schema.model_json_schema())
        response = self.model.chat.completions.create(
            model=self._model_name,
            messages=[{"role": "user", "content": content}],
            temperature=0,
            response_format={"type": "json_object"},
        )
        return response.choices[0].message.content or ""

    async def a_generate(self, prompt: str, schema=None, **kwargs: object) -> str:
        return self.generate(prompt, schema=schema, **kwargs)

    def get_model_name(self) -> str:
        return self._model_name

    def supports_log_probs(self) -> bool:
        return False


def _client() -> tuple[httpx.Client, dict[str, str]]:
    settings = get_settings()
    password = settings.seed_demo_password.get_secret_value()
    client = httpx.Client(base_url="http://127.0.0.1:8000/api/v1", timeout=60)
    token = client.post("/auth/login", json={"username": "ahmed.owner", "password": password}).json()["access_token"]
    return client, {"Authorization": f"Bearer {token}"}


def _latest_scenario_a(client: httpx.Client, headers: dict[str, str]) -> int:
    projects = client.get("/projects", headers=headers).json()
    rows = projects if isinstance(projects, list) else projects.get("items", [])
    candidates = [p for p in rows if p.get("template") == "A" and p.get("current_assessment_id")]
    if not candidates:
        raise SystemExit("No scenario A assessment found for ahmed.owner.")
    return int(candidates[0]["current_assessment_id"])


def _score(metric: GEval, case: LLMTestCase) -> None:
    metric.measure(case)
    print(f"  {metric.score:.2f}  {metric.reason}")


def main() -> None:
    client, headers = _client()
    assessment_id = int(sys.argv[1]) if len(sys.argv) > 1 else _latest_scenario_a(client, headers)
    assessment = client.get(f"/assessments/{assessment_id}", headers=headers).json()
    version_n = assessment.get("current_version") or 0
    if not version_n:
        raise SystemExit(
            f"Assessment {assessment_id} has no persisted version yet (status {assessment.get('status')})."
        )
    version = client.get(f"/assessments/{assessment_id}/versions/{version_n}", headers=headers).json()
    questions = client.get(f"/assessments/{assessment_id}/clarifications", headers=headers).json()
    executions = client.get(f"/assessments/{assessment_id}/executions", headers=headers).json()

    print(f"assessment {assessment['ref']} version {version_n} risk {version['risk_level']} {version['risk_score']}")
    verified = rejected = 0
    for finding in version["findings"]:
        for evidence in finding["evidence"]:
            if evidence["status"] == "verified":
                verified += 1
            else:
                rejected += 1
    print(f"quotes verified {verified} rejected {rejected}")
    models = sorted({e["model"] for e in executions if e.get("model")})
    print("agent models:", ", ".join(models) or "(none)")

    judge = OpenRouterJudge()
    print("judge:", judge.get_model_name())
    faithful = GEval(
        name="Finding faithfulness",
        evaluation_steps=[
            "Read only the verified quotes in retrieval context. They are the sole facts.",
            "Score how fully the finding's description and recommendation follow those quotes.",
            "A claim that is not in a quote, or that treats missing evidence as compliance, scores low.",
            "Status wording that matches an explicit gap or violation in the quotes scores high.",
        ],
        evaluation_params=[SingleTurnParams.INPUT, SingleTurnParams.ACTUAL_OUTPUT, SingleTurnParams.RETRIEVAL_CONTEXT],
        model=judge,
        async_mode=False,
        threshold=0.5,
    )
    print("Faithfulness of core findings")
    faith_scores: list[float] = []
    for finding in version["findings"]:
        if finding["policy_code"] not in CORE:
            continue
        quotes = [e["quote"] for e in finding["evidence"] if e["status"] == "verified" and e.get("quote")]
        if not quotes:
            print(f"  {finding['policy_code']} skipped (no verified quote)")
            continue
        case = LLMTestCase(
            input=(
                f"Control {finding['policy_code']}. Engine status {finding['status']}. "
                f"Gaps: {', '.join(finding['gaps']) or 'none'}."
            ),
            actual_output=f"{finding['description']}\nRecommendation: {finding.get('recommendation') or 'none'}",
            retrieval_context=quotes,
        )
        _score(faithful, case)
        faith_scores.append(float(faithful.score))

    actions = version.get("remediation") or []
    report = version.get("report") or {}
    action_text = report.get("executive_summary") or ""
    if actions:
        action_text += "\n" + "\n".join(
            f"{a.get('priority')} {a.get('policy_code')}: {a.get('action')}" for a in actions
        )
    relevant = GEval(
        name="Remediation relevance",
        evaluation_steps=[
            "Compare the summary and remediation actions to the control findings in the input.",
            "High score: every action addresses a stated gap or non-compliance, and no action changes a status.",
            "Low score: an action invents a control outcome or ignores a critical gap.",
        ],
        evaluation_params=[SingleTurnParams.INPUT, SingleTurnParams.ACTUAL_OUTPUT],
        model=judge,
        async_mode=False,
        threshold=0.5,
    )
    findings_brief = "\n".join(
        f"{f['policy_code']} {f['status']}: {f['description'][:240]}"
        for f in version["findings"]
        if f["policy_code"] in CORE
    )
    print("Remediation relevance")
    _score(relevant, LLMTestCase(input=findings_brief, actual_output=action_text or "(no remediation text)"))

    if questions:
        gaps = "\n".join(
            f"{f['policy_code']} gaps: {', '.join(f['gaps'])}" for f in version["findings"] if f["gaps"]
        )
        asked = "\n".join(f"{', '.join(q['policy_codes'])}: {q['question']}" for q in questions)
        clarify = GEval(
            name="Clarification relevance",
            evaluation_steps=[
                "Each question should ask for a fact that the gaps say is missing.",
                "A question about a control with no gap, or a question the submission already answered, scores low.",
            ],
            evaluation_params=[SingleTurnParams.INPUT, SingleTurnParams.ACTUAL_OUTPUT],
            model=judge,
            async_mode=False,
            threshold=0.5,
        )
        print("Clarification relevance")
        _score(clarify, LLMTestCase(input=gaps or "(no gaps recorded)", actual_output=asked))

    if faith_scores:
        print(f"mean core faithfulness {sum(faith_scores) / len(faith_scores):.2f} over {len(faith_scores)} findings")


if __name__ == "__main__":
    main()
