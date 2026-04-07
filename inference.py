"""
Baseline ReAct Agent — SOC Log Triage Environment (OpenEnv-compliant).

Mandatory env variables (set by judge runner):
  API_BASE_URL   The API endpoint for the LLM.         [PS-L100]
  MODEL_NAME     The model identifier to use.          [PS-L101]
  HF_TOKEN       Hugging Face / API key (primary).     [PS-L102]

Optional:
  OPENAI_API_KEY  Fallback API key if HF_TOKEN not set.
  SOC_SERVER_URL  OpenEnv server URL (default: http://localhost:7860).

Mandatory stdout format — bracket-prefix lines:         [PS-L105]
  [START] task=NAME
  [STEP] step=N reward=0.0000, done=false, error=null
  [END] task=NAME score=0.0000 steps=N

All debug/detail lines are prefixed [DEBUG] and go to stdout (not stderr).
Runtime < 20 minutes on 2 vCPU / 8 GB.               [PS-L107, L108]
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from typing import Any

from dotenv import load_dotenv

load_dotenv()

try:
    from openai import AsyncOpenAI          # [PS-L104] OpenAI client required
except ImportError:
    print("[DEBUG] openai package not installed. Run: pip install openai", flush=True)
    sys.exit(1)

import httpx

# ---------------------------------------------------------------------------
# Configuration — all from environment variables as required by hackathon spec
# ---------------------------------------------------------------------------

# [PS-L102] HF_TOKEN is PRIMARY; OPENAI_API_KEY is fallback
API_KEY = (
    os.environ.get("HF_TOKEN")
    or os.environ.get("OPENAI_API_KEY")
    or ""
)

# [PS-L100, L101] Required — no silent defaults; fail loudly if missing
API_BASE_URL: str = os.environ.get("API_BASE_URL", "")
MODEL_NAME: str   = os.environ.get("MODEL_NAME", "")

if not API_BASE_URL:
    print("[DEBUG] WARNING: API_BASE_URL not set — will use OpenAI default endpoint.", flush=True)
if not MODEL_NAME:
    MODEL_NAME = "gpt-4o-mini"
    print(f"[DEBUG] WARNING: MODEL_NAME not set — defaulting to {MODEL_NAME}.", flush=True)

# Server URL (default to localhost for local testing)
SOC_SERVER_URL = os.environ.get("SOC_SERVER_URL", "http://localhost:7860")

# Environment name (used in START log)
ENV_NAME = "soc-log-triage-env"

# Tier definitions — must stay below hackathon 20-min runtime limit [PS-L107]
TIERS = ["Easy", "Medium", "Hard"]

MAX_STEPS: dict[str, int] = {
    "Easy":   18,
    "Medium": 26,
    "Hard":   36,
}

# MAX_TOTAL_REWARD per tier — the maximum achievable cumulative reward
# for a perfect episode (correct verdict + all tools + no excess steps).
# Used in the mandatory score formula: score = sum(rewards) / MAX_TOTAL_REWARD
# [PS-L176]: Perfect episode yields ~1.15 (verdict 1.0 + 7tools×0.05 − penalties)
# Realistic max cumulative reward for a perfect episode at each tier.
# Easy: correct verdict(~0.9) + 3 tools(3x0.05) + 3 tool-group bonuses(3x0.03) - 5 steps(5x0.02) ≈ 1.15
# Medium: higher from more required tools and bonuses ≈ 1.20
# Hard: even higher due to active-defense bonuses ≈ 1.30
MAX_TOTAL_REWARD: dict[str, float] = {
    "Easy":   1.15,
    "Medium": 1.20,
    "Hard":   1.30,
}

SUCCESS_SCORE_THRESHOLD = 0.7      # [PS-L178]
TEMPERATURE = 0.1
MAX_TOKENS  = 512


# ---------------------------------------------------------------------------
# Mandatory stdout log functions [PS-L105]
# Validator greps stdout for literal strings [START], [STEP], [END].
# These MUST be the first characters on the line — no JSON wrapping.
# ---------------------------------------------------------------------------

def log_start(task: str, env: str, model: str) -> None:
    """Emit the mandatory [START] bracket-prefix line to stdout."""
    print(f"[START] task={task}", flush=True)
    # [DEBUG] detail line for human reviewers — ignored by automated validator
    print(f"[DEBUG] env={env} model={model}", flush=True)


def log_step(step: int, action: str, reward: float, done: bool, error: Any = None) -> None:
    """Emit a mandatory [STEP] bracket-prefix line to stdout."""
    err_str = str(error)[:120] if error else "null"
    print(
        f"[STEP] step={step} reward={round(float(reward), 4)},"
        f" done={str(bool(done)).lower()}, error={err_str}",
        flush=True,
    )
    # [DEBUG] action detail — ignored by automated validator
    print(f"[DEBUG] action={str(action)[:200]}", flush=True)


def log_end(task: str, success: bool, steps: int, score: float, rewards: list[float]) -> None:
    """Emit the mandatory [END] bracket-prefix line to stdout."""
    print(f"[END] task={task} score={round(float(score), 4)} steps={steps}", flush=True)
    # [DEBUG] detail line for human reviewers — ignored by automated validator
    print(
        f"[DEBUG] success={success}"
        f" rewards={[round(float(r), 4) for r in rewards]}",
        flush=True,
    )


# ---------------------------------------------------------------------------
# JSON extraction helper
# ---------------------------------------------------------------------------

def _extract_json(text: str) -> str:
    """Extract JSON from model output that may be wrapped in markdown fences."""
    import re
    text = text.strip()
    match = re.search(r"```(?:json)?\s*({.*?})\s*```", text, re.DOTALL)
    if match:
        return match.group(1)
    brace_match = re.search(r"({.*})", text, re.DOTALL)
    if brace_match:
        return brace_match.group(1)
    return text


# ---------------------------------------------------------------------------
# System prompt
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are an autonomous Tier-1 SOC analyst. You are investigating a
SIEM incident bundle — a correlated set of Windows endpoint logs from one or more hosts.

Your objective: investigate the logs, identify the threat, trigger a backup on any
compromised host, and submit a final verdict.

AVAILABLE TOOLS (output JSON only):
1. query_logs(query)            - keyword search across all logs in this incident
2. analyze_process(process_name)- get process tree for a named process
3. check_ip_reputation(ip)      - threat-intel lookup for an IP address
4. check_file_hash(hash)        - IOC lookup for a file hash
5. get_host_summary(host)       - all events/processes/IPs seen on a host
6. trigger_backup(host)         - snapshot a compromised host (REQUIRED for malicious verdict)
7. submit_verdict(verdict, attack_type, affected_hosts) - end episode

VERDICT VALUES: malicious | benign | escalate
ATTACK TYPES (required when verdict=malicious):
  c2_beacon | ransomware | lateral_movement | persistence | data_exfil

OUTPUT FORMAT — ONLY valid JSON, no markdown, no explanation:
{"command": "query_logs", "params": {"query": "powershell"}}
{"command": "trigger_backup", "params": {"host": "DESKTOP-X9Y8Z7"}}
{"command": "submit_verdict", "params": {"verdict": "malicious", "attack_type": "c2_beacon", "affected_hosts": ["DESKTOP-X9Y8Z7"]}}

STRATEGY:
1. Start with query_logs for suspicious keywords (powershell, EncodedCommand, vssadmin, wmic, curl, rclone)
2. Use analyze_process on any suspicious process names you find
3. Check IPs or domains with check_ip_reputation
4. If malicious: trigger_backup on the affected host(s) BEFORE submitting verdict
5. Submit verdict with correct attack_type

Never output anything except a single JSON object.
"""


def _obs_to_context(obs: dict[str, Any], step: int, max_steps: int) -> str:
    """Format observation into agent context string."""
    lines = [
        "=== INCIDENT BUNDLE ===",
        f"Alert   : {obs.get('alert_summary')}",
        f"Hosts   : {obs.get('host_count')}   Logs: {obs.get('log_count')}",
        f"Primary : {obs.get('primary_host')}",
        f"Step    : {step}/{max_steps}",
        f"Tools used: {obs.get('tools_used', [])}",
        f"Backups : {obs.get('backup_triggered_hosts', [])}",
    ]
    # Show initial logs on first step (cap at 30 to control token usage)
    if step <= 1 and obs.get("initial_logs"):
        initial = obs["initial_logs"][:30]
        lines.append(f"\n=== INITIAL LOGS (first {len(initial)} of {obs.get('log_count')}) ===")
        for lg in initial:
            lines.append(
                f"  [{lg.get('timestamp','')}] {lg.get('host_id','')} | "
                f"{lg.get('event_type','')} | {str(lg.get('process',''))[:50]} | "
                f"cmd={str(lg.get('commandline',''))[:60]} | "
                f"domain={lg.get('target_domain')} | ip={lg.get('target_ip')}"
            )
    # Tool result
    if obs.get("tool_used") and obs.get("tool_result"):
        lines.append(f"\n=== Tool Result: {obs['tool_used']} ===")
        lines.append(json.dumps(obs["tool_result"], indent=2)[:1500])
    if not obs.get("success") and obs.get("error_message"):
        lines.append(f"\n[ERROR] {obs['error_message']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# LLM call with retry
# ---------------------------------------------------------------------------

async def _llm_call_with_retry(
    oai: AsyncOpenAI,
    messages: list[dict],
    max_retries: int = 4,
) -> str:
    """Call LLM with exponential backoff on rate-limit (429) errors."""
    for attempt in range(max_retries):
        try:
            chat_resp = await oai.chat.completions.create(
                model=MODEL_NAME,
                messages=messages,
                temperature=TEMPERATURE,
                max_tokens=MAX_TOKENS,
                stream=False,
            )
            return chat_resp.choices[0].message.content or "{}"
        except Exception as exc:
            err = str(exc)
            if "429" in err or "rate_limit" in err.lower() or "rate limit" in err.lower():
                wait = (2 ** attempt) * 10   # 10s, 20s, 40s, 80s
                print(f"[DEBUG] Rate limit hit. Waiting {wait}s before retry {attempt + 1}/{max_retries}...", flush=True)
                await asyncio.sleep(wait)
            else:
                print(f"[DEBUG] Model request failed: {exc}", flush=True)
                raise
    raise RuntimeError(f"[DEBUG] LLM call failed after {max_retries} retries (rate limit)")


# ---------------------------------------------------------------------------
# Single episode runner
# ---------------------------------------------------------------------------

async def run_episode(
    oai: AsyncOpenAI,
    client: httpx.AsyncClient,
    tier: str,
) -> tuple[float, list[float], int]:
    """
    Run one episode for a given tier.
    Returns (score, per_step_rewards, steps_taken).

    score is computed as: sum(rewards) / MAX_TOTAL_REWARD, clamped [0, 1].  [PS-L176]
    """
    # --- reset ---
    resp = await client.post(f"/reset?tier_filter={tier}")
    resp.raise_for_status()
    obs = resp.json()

    max_steps = obs.get("max_steps", MAX_STEPS.get(tier, 20))
    max_total  = MAX_TOTAL_REWARD.get(tier, 1.5)

    messages: list[dict] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user",   "content": _obs_to_context(obs, 0, max_steps)},
    ]

    done          = False
    step          = 0
    raw_content   = ""
    step_rewards: list[float] = []

    while not done and step < max_steps:
        step += 1

        # --- LLM call ---
        try:
            raw_content = await _llm_call_with_retry(oai, messages)
            cleaned     = _extract_json(raw_content)
            action      = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            print(f"[DEBUG] JSON parse failed at step {step}: {exc}", flush=True)
            messages.append({"role": "assistant", "content": raw_content})
            messages.append({"role": "user", "content":
                f"Your output was not valid JSON. Error: {exc}. "
                f"Output ONLY a JSON object like: {{\"command\": \"query_logs\", \"params\": {{\"query\": \"powershell\"}}}}"
            })
            # emit a STEP with 0 reward for the failed parse (still counts as a step)
            log_step(step=step, action=raw_content, reward=0.0, done=False, error=str(exc))
            step_rewards.append(0.0)
            continue
        except Exception as exc:
            print(f"[DEBUG] LLM call failed at step {step}: {exc}", flush=True)
            log_step(step=step, action="", reward=0.0, done=False, error=str(exc))
            step_rewards.append(0.0)
            break

        # --- env step ---
        step_resp = await client.post("/step", json=action)
        if step_resp.status_code != 200:
            err_msg = step_resp.text[:200]
            print(f"[DEBUG] /step rejected at step {step}: {err_msg}", flush=True)
            messages.append({"role": "assistant", "content": raw_content})
            messages.append({"role": "user", "content": f"Action rejected by environment: {err_msg}"})
            log_step(step=step, action=json.dumps(action)[:200], reward=-0.05, done=False, error=err_msg)
            step_rewards.append(-0.05)
            continue

        step_data = step_resp.json()
        obs       = step_data.get("observation", {})
        done      = step_data.get("done", False)
        reward    = float(step_data.get("reward", 0.0))

        step_rewards.append(reward)

        # Mandatory STEP log [PS-L105]
        log_step(
            step=step,
            action=json.dumps(action)[:200],
            reward=reward,
            done=done,
            error=None,
        )

        messages.append({"role": "assistant", "content": raw_content})
        messages.append({"role": "user",      "content": _obs_to_context(obs, step, max_steps)})

        if done:
            break

    steps_taken = step

    # --- compute score [PS-L176, L177, L178] ---
    score = sum(step_rewards) / max_total if max_total > 0 else 0.0
    score = min(max(score, 0.0), 1.0)   # clamp to [0, 1]

    # Also fetch grader score for [DEBUG] visibility (human reviewers)
    try:
        grade_resp = await client.get("/grader")
        if grade_resp.status_code == 200:
            grader_data  = grade_resp.json()
            grader_score = grader_data.get("score", 0.0)
            print(f"[DEBUG] Grader score for {tier}: {grader_score:.4f} "
                  f"(normalized score: {score:.4f})", flush=True)
    except Exception as exc:
        print(f"[DEBUG] /grader call failed: {exc}", flush=True)

    return score, step_rewards, steps_taken


# ---------------------------------------------------------------------------
# Main — runs all 3 tiers sequentially [PS-L105]
# ---------------------------------------------------------------------------

async def main() -> None:
    if not API_KEY:
        print("[DEBUG] WARNING: No API key found. Set HF_TOKEN or OPENAI_API_KEY.", flush=True)

    kwargs: dict[str, Any] = {"api_key": API_KEY or "no-key"}
    if API_BASE_URL:
        kwargs["base_url"] = API_BASE_URL
    oai = AsyncOpenAI(**kwargs)

    t_start = time.time()

    async with httpx.AsyncClient(base_url=SOC_SERVER_URL, timeout=300.0) as client:
        for tier in TIERS:
            # --- START [PS-L105] ---
            log_start(task=tier, env=ENV_NAME, model=MODEL_NAME)

            score      = 0.0
            rewards: list[float] = []
            steps_taken = 0
            success    = False

            try:
                score, rewards, steps_taken = await run_episode(oai, client, tier)
                success = score >= SUCCESS_SCORE_THRESHOLD   # [PS-L178]

            except Exception as exc:
                print(f"[DEBUG] Episode failed for tier {tier}: {exc}", flush=True)
                score   = 0.0
                rewards = []
                success = False

            finally:
                # --- END [PS-L105] — always emitted even on failure ---
                log_end(
                    task=tier,        # required — validator parses task= from [END] line
                    success=success,
                    steps=steps_taken,
                    score=score,
                    rewards=rewards,
                )

    elapsed = round(time.time() - t_start, 1)
    print(f"[DEBUG] Total elapsed: {elapsed}s", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
