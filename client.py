"""
EnvClient wrapper for the SOC Log Triage Environment.

Follows the OpenEnv Module 4 EnvClient pattern:
  - Subclasses EnvClient[LogTriageAction, LogTriageObservation, LogTriageState]
  - Implements three abstract methods: _step_payload, _parse_result, _parse_state
  - Supports both async (recommended) and sync usage

Async usage::

    async with SocTriageEnv(base_url="http://localhost:7860") as env:
        obs  = await env.reset(tier_filter="Easy")
        result = await env.step(LogTriageAction(
            command="query_logs", params={"query": "powershell"}
        ))
        result = await env.step(LogTriageAction(
            command="trigger_backup",
            params={"host": "DESKTOP-X9Y8Z7"}
        ))
        result = await env.step(LogTriageAction(
            command="submit_verdict",
            params={"verdict": "malicious", "attack_type": "c2_beacon",
                    "affected_hosts": ["DESKTOP-X9Y8Z7"]}
        ))

Sync usage::

    with SocTriageEnv(base_url="http://localhost:7860").sync() as env:
        obs = env.reset()
        result = env.step(LogTriageAction(
            command="query_logs", params={"query": "powershell"}
        ))
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import Any

import httpx

from models import (
    LogTriageAction,
    LogTriageObservation,
    LogTriageState,
    LogVerdict,
    ToolName,
)

# ---------------------------------------------------------------------------
# Try to import openenv EnvClient; fall back to a minimal HTTP shim.
# ---------------------------------------------------------------------------
try:
    from openenv.core.env_client import EnvClient          # type: ignore
    from openenv.core.client_types import StepResult       # type: ignore
    _HAS_OPENENV = True
except ImportError:
    _HAS_OPENENV = False

    class StepResult:                                       # type: ignore  # pragma: no cover
        """Minimal shim for StepResult when openenv-core is not installed."""
        def __init__(self, observation: Any, reward: Any, done: bool, info: dict | None = None):
            self.observation = observation
            self.reward = reward
            self.done = done
            self.info = info or {}

    class EnvClient:                                        # type: ignore  # pragma: no cover
        """Minimal HTTP shim when openenv-core is not installed."""
        def __init__(self, base_url: str, **kwargs: Any) -> None:
            self._base_url = base_url.rstrip("/")
            self._http: httpx.AsyncClient | None = None

        async def __aenter__(self) -> "EnvClient":
            self._http = httpx.AsyncClient(base_url=self._base_url, timeout=60.0)
            return self

        async def __aexit__(self, *_: Any) -> None:
            if self._http:
                await self._http.aclose()
                self._http = None

        async def _post(self, path: str, json: dict | None = None) -> dict[str, Any]:
            assert self._http is not None
            resp = await self._http.post(path, json=json or {})
            resp.raise_for_status()
            return resp.json()

        async def _get(self, path: str) -> dict[str, Any]:
            assert self._http is not None
            resp = await self._http.get(path)
            resp.raise_for_status()
            return resp.json()

        def sync(self) -> "_SyncWrapper":
            return _SyncWrapper(self)


# ===========================================================================
# SocTriageEnv — Main Client (OpenEnv EnvClient subclass)
# ===========================================================================

class SocTriageEnv(EnvClient):  # type: ignore
    """
    OpenEnv client for the SOC Log Triage Environment.

    Implements the three-method OpenEnv EnvClient interface:
      - _step_payload(action)  → JSON dict to POST to /step
      - _parse_result(payload) → StepResult from /step response
      - _parse_state(payload)  → LogTriageState from /state response

    Parameters
    ----------
    base_url:
        URL of the running FastAPI server, e.g. ``"http://localhost:7860"``.
    """

    # OpenEnv type contract
    action_type      = LogTriageAction
    observation_type = LogTriageObservation
    state_type       = LogTriageState

    def __init__(self, base_url: str = "http://localhost:7860", **kwargs: Any) -> None:
        super().__init__(base_url=base_url, **kwargs)
        self._base_url = base_url.rstrip("/")
        self._http: httpx.AsyncClient | None = None

    # ------------------------------------------------------------------
    # Context manager
    # ------------------------------------------------------------------

    async def __aenter__(self) -> "SocTriageEnv":
        self._http = httpx.AsyncClient(base_url=self._base_url, timeout=60.0)
        return self

    async def __aexit__(self, *_: Any) -> None:
        if self._http:
            await self._http.aclose()
            self._http = None

    # ------------------------------------------------------------------
    # OpenEnv EnvClient abstract method implementations
    # ------------------------------------------------------------------

    def _step_payload(self, action: LogTriageAction) -> dict[str, Any]:
        """Serialize action to the JSON payload expected by POST /step."""
        payload = action.model_dump()
        # Ensure command is the canonical key (server accepts both 'command' and 'tool')
        if "tool" in payload and "command" not in payload:
            payload["command"] = payload.pop("tool")
        return payload

    def _parse_result(self, payload: dict[str, Any]) -> "StepResult":
        """Parse the /step response into a StepResult."""
        obs_data = payload.get("observation", {})
        obs = LogTriageObservation.model_validate(obs_data) if obs_data else None
        return StepResult(
            observation=obs,
            reward=payload.get("reward"),
            done=payload.get("done", False),
            info=payload.get("info", {}),
        )

    def _parse_state(self, payload: dict[str, Any]) -> LogTriageState:
        """Parse the /state response into a LogTriageState."""
        return LogTriageState.model_validate(payload)

    # ------------------------------------------------------------------
    # Internal HTTP helpers
    # ------------------------------------------------------------------

    async def _http_post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert self._http is not None, "Client not started. Use `async with SocTriageEnv(...) as env:`"
        resp = await self._http.post(path, json=payload)
        resp.raise_for_status()
        return resp.json()

    async def _http_get(self, path: str) -> dict[str, Any]:
        assert self._http is not None
        resp = await self._http.get(path)
        resp.raise_for_status()
        return resp.json()

    # ------------------------------------------------------------------
    # Core OpenEnv interface (HTTP-backed)
    # ------------------------------------------------------------------

    async def reset(self, tier_filter: str | None = None) -> LogTriageObservation:
        """Start a new episode. Optionally filter by tier: Easy | Medium | Hard."""
        qs = f"?tier_filter={tier_filter}" if tier_filter else ""
        data = await self._http_post(f"/reset{qs}", {})
        return LogTriageObservation.model_validate(data)

    async def step(self, action: LogTriageAction) -> StepResult:
        """Execute one action. Returns StepResult(observation, reward, done, info)."""
        payload = self._step_payload(action)
        result  = await self._http_post("/step", payload)
        return self._parse_result(result)

    async def state(self) -> LogTriageState:
        """Return the current episode state (ground truth including expected verdict)."""
        data = await self._http_get("/state")
        return self._parse_state(data)

    async def grader(self) -> dict[str, Any]:
        """Return the deterministic grader score and breakdown for the current episode."""
        return await self._http_get("/grader")

    async def tasks(self) -> dict[str, Any]:
        """Return task descriptions and action/observation schemas."""
        return await self._http_get("/tasks")

    async def health(self) -> dict[str, Any]:
        """Check server health."""
        return await self._http_get("/health")

    # ------------------------------------------------------------------
    # Convenience helpers (log-triage domain)
    # ------------------------------------------------------------------

    async def query_logs(self, query: str) -> StepResult:
        """Keyword search over the incident's Sysmon log bundle."""
        return await self.step(
            LogTriageAction(command=ToolName.QUERY_LOGS, params={"query": query})
        )

    async def analyze_process(self, process_name: str) -> StepResult:
        """Get all log entries for a given process name across all hosts."""
        return await self.step(
            LogTriageAction(command=ToolName.ANALYZE_PROCESS, params={"process_name": process_name})
        )

    async def check_ip_reputation(self, ip: str) -> StepResult:
        """Look up an IP address in the threat-intelligence database."""
        return await self.step(
            LogTriageAction(command=ToolName.CHECK_IP_REPUTATION, params={"ip": ip})
        )

    async def check_file_hash(self, hash_value: str) -> StepResult:
        """Look up a file hash (SHA-256 or MD5) in the IOC database."""
        return await self.step(
            LogTriageAction(command=ToolName.CHECK_FILE_HASH, params={"hash": hash_value})
        )

    async def get_host_summary(self, host: str) -> StepResult:
        """List all distinct processes, IPs, and domains active on a specific host."""
        return await self.step(
            LogTriageAction(command=ToolName.GET_HOST_SUMMARY, params={"host": host})
        )

    async def trigger_backup(self, host: str) -> StepResult:
        """Trigger emergency snapshot of a compromised host."""
        return await self.step(
            LogTriageAction(command=ToolName.TRIGGER_BACKUP, params={"host": host})
        )

    async def submit_verdict(
        self,
        verdict: LogVerdict | str,
        attack_type: str | None = None,
        affected_hosts: list[str] | None = None,
    ) -> StepResult:
        """Submit the final triage verdict and end the episode."""
        v = verdict.value if isinstance(verdict, LogVerdict) else verdict
        params: dict[str, Any] = {"verdict": v}
        if attack_type:
            params["attack_type"] = attack_type
        if affected_hosts:
            params["affected_hosts"] = affected_hosts
        return await self.step(
            LogTriageAction(command=ToolName.SUBMIT_VERDICT, params=params)
        )

    # ------------------------------------------------------------------
    # Sync wrapper
    # ------------------------------------------------------------------

    def sync(self) -> "_SyncWrapper":
        """Return a synchronous wrapper around this async client."""
        return _SyncWrapper(self)


# ===========================================================================
# Sync Wrapper
# ===========================================================================

class _SyncWrapper:
    """
    Synchronous context manager that wraps SocTriageEnv.

    Usage::

        with SocTriageEnv(base_url="...").sync() as env:
            obs = env.reset(tier_filter="Easy")
            result = env.query_logs("powershell")
    """

    def __init__(self, client: SocTriageEnv) -> None:
        self._client = client
        self._loop   = asyncio.new_event_loop()

    def __enter__(self) -> "_SyncWrapper":
        self._loop.run_until_complete(self._client.__aenter__())
        return self

    def __exit__(self, *args: Any) -> None:
        self._loop.run_until_complete(self._client.__aexit__(*args))
        self._loop.close()

    def _run(self, coro: Any) -> Any:
        return self._loop.run_until_complete(coro)

    # Core interface
    def reset(self, tier_filter: str | None = None) -> LogTriageObservation:
        return self._run(self._client.reset(tier_filter=tier_filter))

    def step(self, action: LogTriageAction) -> "StepResult":
        return self._run(self._client.step(action))

    def state(self) -> LogTriageState:
        return self._run(self._client.state())

    def grader(self) -> dict[str, Any]:
        return self._run(self._client.grader())

    def tasks(self) -> dict[str, Any]:
        return self._run(self._client.tasks())

    def health(self) -> dict[str, Any]:
        return self._run(self._client.health())

    # Convenience helpers
    def query_logs(self, query: str) -> "StepResult":
        return self._run(self._client.query_logs(query))

    def analyze_process(self, process_name: str) -> "StepResult":
        return self._run(self._client.analyze_process(process_name))

    def check_ip_reputation(self, ip: str) -> "StepResult":
        return self._run(self._client.check_ip_reputation(ip))

    def check_file_hash(self, hash_value: str) -> "StepResult":
        return self._run(self._client.check_file_hash(hash_value))

    def get_host_summary(self, host: str) -> "StepResult":
        return self._run(self._client.get_host_summary(host))

    def trigger_backup(self, host: str) -> "StepResult":
        return self._run(self._client.trigger_backup(host))

    def submit_verdict(
        self,
        verdict: "LogVerdict | str",
        attack_type: str | None = None,
        affected_hosts: list[str] | None = None,
    ) -> "StepResult":
        return self._run(self._client.submit_verdict(
            verdict=verdict, attack_type=attack_type, affected_hosts=affected_hosts
        ))
