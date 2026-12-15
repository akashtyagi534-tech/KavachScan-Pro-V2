"""KavachScan Pro Max - adaptive multi-agent war room (v4.9.9).

Uses the 5-provider AI key vault:

  * 0 active keys -> deterministic rule-based fallback
  * 1 active key  -> single-agent answer
  * 2+ active keys -> 3-agent collaborative debate (planner / critic / synthesizer)
  * HTTP 429       -> automatic failover to the next active provider key
"""

from __future__ import annotations

from scanner.ai_key_vault import call_provider, get_active_keys


def _deterministic_fallback(prompt: str) -> str:
    text = (prompt or "").strip()
    low = text.lower()
    if any(word in low for word in ("wallet", "balance", "recharge", "withdraw")):
        topic = "wallet/recharge flow"
        fix = "Recompute amounts server-side from the paid ledger and enforce object ownership + idempotency."
    elif any(word in low for word in ("admin", "role", "privilege")):
        topic = "admin/role boundary"
        fix = "Require server-side RBAC on every admin route and never trust role flags from the client."
    elif any(word in low for word in ("token", "jwt", "auth")):
        topic = "token/session handling"
        fix = "Reject alg=none, pin the signing algorithm, enforce exp and server-side revocation."
    else:
        topic = "security review"
        fix = "Validate on the server, minimize exposure and add a regression test for this path."
    return (
        f"Deterministic fallback ({topic}): no AI key is configured. "
        f"Review the request, reproduce it on an authorized test ID, and fix: {fix}"
    )


async def _call_with_failover(keys: list[dict], prompt: str, max_tokens: int = 120) -> tuple[dict | None, dict | None]:
    """Try keys in order; 429 and other failures move to the next provider."""
    attempts: list[dict] = []
    for key in keys:
        result = await call_provider(
            str(key.get("provider") or ""),
            str(key.get("api_key") or ""),
            str(key.get("model_name") or ""),
            str(key.get("base_url") or ""),
            prompt,
            max_tokens=max_tokens,
        )
        attempts.append(
            {
                "provider": key.get("provider"),
                "model": key.get("model_name"),
                "status": result.get("status"),
                "ok": result.get("ok"),
                "rate_limited": bool(result.get("rate_limited")),
            }
        )
        if result.get("ok"):
            result["attempts"] = attempts
            result["used_provider"] = key.get("provider")
            result["used_model"] = key.get("model_name")
            return result, key
    return None, None


async def run_adaptive_swarm(
    prompt: str,
    keys: list[dict] | None = None,
    conn=None,
) -> dict:
    """Run the adaptive swarm and return a report (never includes raw keys)."""
    task = (prompt or "").strip() or "Summarize the current security posture."
    if keys is None:
        keys = get_active_keys(conn) if conn is not None else []
    keys = [k for k in (keys or []) if k.get("api_key")]
    if not keys:
        return {
            "ok": True,
            "mode": "deterministic_fallback",
            "reply": _deterministic_fallback(task),
            "agents": [],
            "active_key_count": 0,
        }

    if len(keys) == 1:
        result, _used = await _call_with_failover(keys, task)
        if result is None:
            return {
                "ok": True,
                "mode": "deterministic_fallback",
                "reply": _deterministic_fallback(task),
                "agents": [],
                "active_key_count": 1,
            }
        return {
            "ok": True,
            "mode": "single_agent",
            "reply": result.get("reply") or "",
            "provider": result.get("used_provider"),
            "model": result.get("used_model"),
            "attempts": result.get("attempts") or [],
            "agents": [{"role": "solo", "provider": result.get("used_provider"), "model": result.get("used_model")}],
            "active_key_count": 1,
        }

    # 3-agent collaborative debate with 429-aware failover.
    plan_prompt = (
        "You are Agent 1 (Planner) in an authorized defensive security review. "
        "Give a short plan to analyze and fix the following task. Task:\n" + task
    )
    plan, plan_key = await _call_with_failover(keys, plan_prompt, max_tokens=140)
    plan_text = (plan or {}).get("reply") or ""

    critic_prompt = (
        "You are Agent 2 (Critic). Find gaps, false positives or unsafe steps in this plan. "
        f"Task:\n{task}\nPlan:\n{plan_text[:1200]}"
    )
    rotate = keys[1 % len(keys):] + keys[:1 % len(keys)]
    critique, critic_key = await _call_with_failover(rotate, critic_prompt, max_tokens=140)
    critique_text = (critique or {}).get("reply") or ""

    synth_prompt = (
        "You are Agent 3 (Synthesizer). Produce the final concise answer with a server fix. "
        f"Task:\n{task}\nPlan:\n{plan_text[:900]}\nCritique:\n{critique_text[:900]}"
    )
    rotate2 = keys[2 % len(keys):] + keys[:2 % len(keys)]
    final, final_key = await _call_with_failover(rotate2, synth_prompt, max_tokens=220)

    reply = (final or {}).get("reply") or plan_text or critique_text or _deterministic_fallback(task)
    agents = []
    for role, key, output in (
        ("planner", plan_key, plan_text),
        ("critic", critic_key, critique_text),
        ("synthesizer", final_key, (final or {}).get("reply") or ""),
    ):
        agents.append(
            {
                "role": role,
                "provider": (key or {}).get("provider"),
                "model": (key or {}).get("model_name"),
                "ok": bool(output),
                "excerpt": (output or "")[:180],
            }
        )
    return {
        "ok": True,
        "mode": "three_agent_debate",
        "reply": reply,
        "agents": agents,
        "active_key_count": len(keys),
        "attempts": {
            "planner": (plan or {}).get("attempts") or [],
            "critic": (critique or {}).get("attempts") or [],
            "synthesizer": (final or {}).get("attempts") or [],
        },
    }
