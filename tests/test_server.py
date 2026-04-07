"""
Integration tests for the SOC Log Triage Environment API endpoints.
All tests use FastAPI TestClient (no live server needed).
"""
import pytest
from fastapi.testclient import TestClient

from server.app import app

client = TestClient(app)


# ---------------------------------------------------------------------------
# /health
# ---------------------------------------------------------------------------

def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert "soc-log-triage-env" in data["environment"]


# ---------------------------------------------------------------------------
# /reset
# ---------------------------------------------------------------------------

def test_reset_returns_incident_metadata():
    resp = client.post("/reset")
    assert resp.status_code == 200
    obs = resp.json()
    assert "incident_id" in obs
    assert "alert_summary" in obs
    assert "primary_host" in obs
    assert obs["host_count"] >= 1
    assert obs["log_count"] > 0
    assert obs["step_number"] == 0
    assert obs["max_steps"] > 0
    assert isinstance(obs["initial_logs"], list)
    # All logs are returned now (no cap) — count must match log_count field
    assert len(obs["initial_logs"]) == obs["log_count"]


def test_reset_tier_filter_easy():
    resp = client.post("/reset?tier_filter=Easy")
    assert resp.status_code == 200


def test_reset_tier_filter_medium():
    resp = client.post("/reset?tier_filter=Medium")
    assert resp.status_code == 200


def test_reset_tier_filter_hard():
    resp = client.post("/reset?tier_filter=Hard")
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# /step — tool calls
# ---------------------------------------------------------------------------

def test_step_query_logs():
    client.post("/reset")
    resp = client.post("/step", json={
        "command": "query_logs",
        "params": {"query": "powershell"},
    })
    assert resp.status_code == 200
    data = resp.json()
    assert "observation" in data
    assert "reward" in data
    assert data["done"] is False


def test_step_get_host_summary():
    client.post("/reset")
    # First get the primary_host from reset
    obs_resp = client.post("/reset")
    primary = obs_resp.json()["primary_host"]

    resp = client.post("/step", json={
        "command": "get_host_summary",
        "params": {"host": primary},
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["observation"]["tool_used"] == "get_host_summary"


def test_step_analyze_process():
    client.post("/reset")
    resp = client.post("/step", json={
        "command": "analyze_process",
        "params": {"process_name": "powershell"},
    })
    assert resp.status_code == 200


def test_step_check_ip_reputation():
    client.post("/reset")
    resp = client.post("/step", json={
        "command": "check_ip_reputation",
        "params": {"ip": "185.220.101.45"},
    })
    assert resp.status_code == 200
    data = resp.json()
    tool_result = data["observation"]["tool_result"]
    assert tool_result is not None
    assert "reputation_score" in tool_result


def test_step_check_file_hash():
    client.post("/reset")
    resp = client.post("/step", json={
        "command": "check_file_hash",
        "params": {"hash": "da39a3ee5e6b4b0d3255bfef95601890afd80709"},
    })
    assert resp.status_code == 200


def test_step_trigger_backup():
    obs_resp = client.post("/reset")
    primary = obs_resp.json()["primary_host"]
    resp = client.post("/step", json={
        "command": "trigger_backup",
        "params": {"host": primary},
    })
    assert resp.status_code == 200
    data = resp.json()
    obs = data["observation"]
    assert primary in obs["backup_triggered_hosts"]


# ---------------------------------------------------------------------------
# /step — invalid actions
# ---------------------------------------------------------------------------

def test_step_invalid_command_rejected():
    client.post("/reset")
    resp = client.post("/step", json={"command": "hack_the_planet", "params": {}})
    assert resp.status_code == 400
    data = resp.json()
    assert data["reward"] == -0.05
    assert "error_message" in data["observation"]


def test_step_missing_required_param():
    client.post("/reset")
    resp = client.post("/step", json={
        "command": "query_logs",
        "params": {},  # missing 'query'
    })
    assert resp.status_code == 400
    assert resp.json()["reward"] == -0.05


def test_step_invalid_verdict():
    client.post("/reset")
    resp = client.post("/step", json={
        "command": "submit_verdict",
        "params": {"verdict": "destroy_everything"},
    })
    assert resp.status_code == 200  # env catches it, returns error_message
    data = resp.json()
    assert data["observation"]["success"] is False
    assert data["done"] is False


# ---------------------------------------------------------------------------
# /state
# ---------------------------------------------------------------------------

def test_state_before_reset():
    # Fresh client — no episode
    from fastapi.testclient import TestClient
    from server.app import app as fresh_app
    import server.app as app_module
    app_module._ENV = None
    c = TestClient(fresh_app)
    resp = c.get("/state")
    assert resp.status_code == 400


def test_state_after_reset():
    client.post("/reset")
    resp = client.get("/state")
    assert resp.status_code == 200
    st = resp.json()
    assert "incident_id" in st
    assert "expected_verdict" in st
    assert "expected_attack_type" in st
    assert st["step_count"] == 0


# ---------------------------------------------------------------------------
# /grader
# ---------------------------------------------------------------------------

def test_grader_before_verdict():
    client.post("/reset")
    resp = client.get("/grader")
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 0.0
    assert data["correct"] is False


def test_grader_score_in_range():
    client.post("/reset?tier_filter=Easy")
    resp = client.get("/grader")
    assert resp.status_code == 200
    score = resp.json()["score"]
    assert 0.0 <= score <= 1.0


# ---------------------------------------------------------------------------
# /tasks
# ---------------------------------------------------------------------------

def test_tasks_structure():
    resp = client.get("/tasks")
    assert resp.status_code == 200
    data = resp.json()
    tasks = data["tasks"]
    assert len(tasks) == 3
    tiers = {t["tier"] for t in tasks}
    assert tiers == {"Easy", "Medium", "Hard"}


def test_tasks_attack_types():
    resp = client.get("/tasks")
    data = resp.json()
    attack_types = data["attack_types"]
    assert "c2_beacon" in attack_types
    assert "ransomware" in attack_types
    assert "lateral_movement" in attack_types
    assert "persistence" in attack_types
    assert "data_exfil" in attack_types


def test_tasks_action_schema():
    resp = client.get("/tasks")
    data = resp.json()
    assert "action_schema" in data
    schema = data["action_schema"]
    assert "properties" in schema


# ---------------------------------------------------------------------------
# Full episode cycle
# ---------------------------------------------------------------------------

def test_full_easy_episode():
    """Complete Easy episode: reset → tool call → backup → verdict → grader."""
    obs_resp = client.post("/reset?tier_filter=Easy")
    obs = obs_resp.json()
    primary = obs["primary_host"]

    # Tool call
    client.post("/step", json={
        "command": "query_logs",
        "params": {"query": "powershell"},
    })

    # Trigger backup
    client.post("/step", json={
        "command": "trigger_backup",
        "params": {"host": primary},
    })

    # Submit verdict
    verdict_resp = client.post("/step", json={
        "command": "submit_verdict",
        "params": {
            "verdict": "malicious",
            "attack_type": "c2_beacon",
            "affected_hosts": [primary],
        },
    })
    data = verdict_resp.json()
    assert data["done"] is True
    assert data["reward"] is not None

    # Grader
    grade_resp = client.get("/grader")
    assert grade_resp.status_code == 200
    gdata = grade_resp.json()
    assert 0.0 <= gdata["score"] <= 1.0
    assert "expected_verdict" in gdata
    assert "expected_attack_type" in gdata


# ---------------------------------------------------------------------------
# Phase 2: Grader determinism tests [PS-L58]
# The judges literally disqualify you if graders always return the same score
# or if the same input gives different outputs. These tests catch both problems.
# ---------------------------------------------------------------------------

class TestGraderDeterminism:
    """
    Same input state must ALWAYS produce the same score.
    This is non-negotiable for a fair RL environment — if the reward is random,
    the agent can never learn anything meaningful.
    """

    def _make_malicious_state(self, tier: str = "Easy", steps: int = 5):
        """Helper: build a malicious episode state with a correct verdict."""
        from models import LogTriageState, LogVerdict, AttackType, DifficultyTier
        return LogTriageState(
            episode_id="test-det-001",
            incident_id="INC-TEST",
            alert_summary="Test incident",
            primary_host="DESKTOP-TEST",
            affected_hosts=["DESKTOP-TEST"],
            step_count=steps,
            max_steps=20,
            expected_verdict=LogVerdict.MALICIOUS,
            expected_attack_type=AttackType.C2_BEACON,
            difficulty_tier=DifficultyTier(tier),
            # used query_logs + analyze_process (covers Easy's required group)
            tools_used=["query_logs", "analyze_process", "get_host_summary", "trigger_backup"],
            backup_triggered_hosts=["DESKTOP-TEST"],
            verdict_submitted=True,
            final_verdict=LogVerdict.MALICIOUS,
            final_attack_type=AttackType.C2_BEACON,
            final_affected_hosts=["DESKTOP-TEST"],
            cumulative_reward=0.0,
        )

    def _make_benign_state(self, tier: str = "Easy", steps: int = 5):
        """Helper: build a benign episode state with a correct verdict."""
        from models import LogTriageState, LogVerdict, AttackType, DifficultyTier
        return LogTriageState(
            episode_id="test-det-002",
            incident_id="INC-TEST-BENIGN",
            alert_summary="Benign test incident",
            primary_host="SRV-TEST",
            affected_hosts=["SRV-TEST"],
            step_count=steps,
            max_steps=20,
            expected_verdict=LogVerdict.BENIGN,
            expected_attack_type=AttackType.BENIGN,
            difficulty_tier=DifficultyTier(tier),
            tools_used=["query_logs", "get_host_summary"],
            backup_triggered_hosts=[],   # correct: no backup on benign
            verdict_submitted=True,
            final_verdict=LogVerdict.BENIGN,
            final_attack_type=None,
            final_affected_hosts=[],
            cumulative_reward=0.0,
        )

    def test_same_state_always_same_score(self):
        """Running grader twice on identical state must give identical score. [PS-L58]"""
        from server.grader import grade
        state = self._make_malicious_state()
        score1 = grade(state).score
        score2 = grade(state).score
        score3 = grade(state).score   # three times just to be sure
        assert score1 == score2 == score3, (
            f"Grader is non-deterministic! Got {score1}, {score2}, {score3}"
        )

    def test_score_always_in_range(self):
        """Every grader output must be in [0.0, 1.0]. Always. [PS-L57]"""
        from server.grader import grade
        states = [
            self._make_malicious_state("Easy", 5),
            self._make_malicious_state("Medium", 9),
            self._make_malicious_state("Hard", 14),
            self._make_benign_state("Easy", 4),
            self._make_benign_state("Hard", 20),
        ]
        for s in states:
            result = grade(s)
            assert 0.0 <= result.score <= 1.0, (
                f"Score {result.score} out of [0, 1] for tier={s.difficulty_tier}, "
                f"steps={s.step_count}"
            )


# ---------------------------------------------------------------------------
# Phase 2: Grader variance tests [PS-L84]
# "Graders that always return the same score" = DISQUALIFIED.
# Different agent behaviors must produce meaningfully different scores.
# ---------------------------------------------------------------------------

class TestGraderVariance:
    """
    The whole point of a grader is to tell apart good agents from bad ones.
    If everyone gets 0.5, the grader is useless and we get disqualified.
    These tests make sure different behaviors produce different scores.
    """

    def _grade_scenario(self, verdict, attack_type, tools, backup_hosts, steps=5, tier="Easy"):
        """Helper to quickly grade a custom scenario."""
        from server.grader import grade
        from models import (
            LogTriageState, LogVerdict, AttackType, DifficultyTier
        )
        try:
            av = LogVerdict(verdict)
        except ValueError:
            av = LogVerdict.BENIGN
        try:
            at = AttackType(attack_type) if attack_type else None
        except ValueError:
            at = None

        state = LogTriageState(
            episode_id="var-test",
            incident_id="INC-VAR",
            alert_summary="Variance test",
            primary_host="HOST-01",
            affected_hosts=["HOST-01"],
            step_count=steps,
            max_steps=20,
            expected_verdict=LogVerdict.MALICIOUS,
            expected_attack_type=AttackType.C2_BEACON,
            difficulty_tier=DifficultyTier(tier),
            tools_used=tools,
            backup_triggered_hosts=backup_hosts,
            verdict_submitted=True,
            final_verdict=av,
            final_attack_type=at,
            final_affected_hosts=["HOST-01"] if verdict == "malicious" else [],
            cumulative_reward=0.0,
        )
        return grade(state).score

    def test_correct_scores_higher_than_wrong(self):
        """Correct verdict must score higher than wrong verdict. Basic sanity check."""
        correct_score = self._grade_scenario(
            "malicious", "c2_beacon",
            ["query_logs", "analyze_process", "get_host_summary", "trigger_backup"],
            ["HOST-01"], steps=5
        )
        wrong_score = self._grade_scenario(
            "benign", None,   # wrong verdict on a malicious incident
            ["query_logs"],
            [], steps=5
        )
        assert correct_score > wrong_score, (
            f"Correct ({correct_score}) must beat wrong ({wrong_score})"
        )

    def test_investigated_scores_higher_than_no_investigation(self):
        """
        Agent that investigated properly should score higher than one that
        just guessed the verdict without using any tools.
        [PS-L78] Score variance check
        """
        investigated = self._grade_scenario(
            "malicious", "c2_beacon",
            ["query_logs", "analyze_process", "get_host_summary", "trigger_backup"],
            ["HOST-01"], steps=6
        )
        no_investigation = self._grade_scenario(
            "malicious", "c2_beacon",
            [],    # no tools at all — just guessed
            ["HOST-01"], steps=1
        )
        assert investigated > no_investigation, (
            f"Investigated ({investigated}) must beat no-investigation ({no_investigation})"
        )

    def test_three_distinct_behavior_levels(self):
        """
        Perfect > Partial > Bad. If all three are the same, the grader
        isn't differentiating behavior — that's the disqualification case.
        """
        perfect = self._grade_scenario(
            "malicious", "c2_beacon",
            ["query_logs", "analyze_process", "get_host_summary", "trigger_backup"],
            ["HOST-01"], steps=5
        )
        partial = self._grade_scenario(
            "malicious", "lateral_movement",   # wrong attack type but right verdict
            ["query_logs"],
            ["HOST-01"], steps=10
        )
        bad = self._grade_scenario(
            "benign", None,    # completely wrong verdict
            [],
            [], steps=1
        )
        assert perfect > partial > bad, (
            f"Must have: perfect({perfect}) > partial({partial}) > bad({bad})"
        )


# ---------------------------------------------------------------------------
# Phase 2: Difficulty progression tests [PS-L59]
# Hard task must genuinely be harder. Same lazy agent behavior on Hard
# should score lower than on Easy. This is what "meaningful difficulty
# progression" means to the judges.
# ---------------------------------------------------------------------------

class TestDifficultyProgression:
    """
    Easy should be ... easy. Hard should be hard.
    A lazy agent (correct verdict but no proper tools) should score much
    lower on Hard than on Easy. This is what justifies having 3 tiers.
    """

    def _lazy_agent_score(self, tier: str) -> float:
        """Simulate an agent that gets the verdict right but doesn't investigate properly."""
        from server.grader import grade
        from models import LogTriageState, LogVerdict, AttackType, DifficultyTier
        state = LogTriageState(
            episode_id="diff-test",
            incident_id="INC-DIFF",
            alert_summary="Difficulty test",
            primary_host="HOST-01",
            affected_hosts=["HOST-01"],
            # Uses ideal steps but skips investigation tools
            step_count={"Easy": 6, "Medium": 9, "Hard": 14}[tier],
            max_steps={"Easy": 20, "Medium": 28, "Hard": 40}[tier],
            expected_verdict=LogVerdict.MALICIOUS,
            expected_attack_type=AttackType.C2_BEACON,
            difficulty_tier=DifficultyTier(tier),
            tools_used=["query_logs"],   # only 1 tool — not enough for Medium/Hard
            backup_triggered_hosts=["HOST-01"],
            verdict_submitted=True,
            final_verdict=LogVerdict.MALICIOUS,
            final_attack_type=AttackType.C2_BEACON,
            final_affected_hosts=["HOST-01"],
            cumulative_reward=0.0,
        )
        return grade(state).score

    def test_easy_scores_higher_than_hard_for_lazy_agent(self):
        """
        Same lazy investigation should score higher on Easy than Hard.
        Easy only needs 1 tool group; Hard needs 3. So partial coverage
        hurts more on Hard. This is the difficulty progression mechanic.
        """
        easy_score = self._lazy_agent_score("Easy")
        hard_score  = self._lazy_agent_score("Hard")
        assert easy_score > hard_score, (
            f"Easy ({easy_score:.3f}) should score higher than Hard ({hard_score:.3f}) "
            f"for same lazy behavior"
        )

    def test_all_tiers_produce_different_scores(self):
        """All three tiers must give different scores for the same partial behavior."""
        easy   = self._lazy_agent_score("Easy")
        medium = self._lazy_agent_score("Medium")
        hard   = self._lazy_agent_score("Hard")
        # At minimum, not all the same
        assert not (easy == medium == hard), (
            f"All tiers returned same score {easy} — difficulty progression broken!"
        )


# ---------------------------------------------------------------------------
# Phase 2: Dense reward tests — verify per-step rewards work correctly
# ---------------------------------------------------------------------------

class TestDenseRewards:
    """
    Every step should give meaningful reward signal, not just the final verdict.
    This is what makes the environment useful for RL training.
    """

    def test_first_tool_call_gives_positive_reward(self):
        """The first time you call a new tool, you should get a positive reward."""
        client.post("/reset?tier_filter=Easy")
        resp = client.post("/step", json={
            "command": "query_logs",
            "params": {"query": "powershell"},
        })
        data = resp.json()
        # Reward should be positive (new_tool+relevance) minus step penalty
        # = 0.05 + 0.03 - 0.02 = +0.06 net (still positive)
        reward = data["reward"]
        assert reward > 0, f"First relevant tool call should give positive reward, got {reward}"

    def test_repeat_call_penalty_applied(self):
        """Calling the exact same tool+params twice should get penalized the second time."""
        client.post("/reset?tier_filter=Easy")

        # First call — positive reward
        resp1 = client.post("/step", json={
            "command": "query_logs",
            "params": {"query": "powershell"},
        })
        reward1 = resp1.json()["reward"]

        # Second identical call — should be penalized
        resp2 = client.post("/step", json={
            "command": "query_logs",
            "params": {"query": "powershell"},   # exact same params!
        })
        reward2 = resp2.json()["reward"]

        assert reward2 < reward1, (
            f"Repeat call should get lower reward than first call. "
            f"First: {reward1}, Second: {reward2}"
        )

    def test_step_reward_always_present_in_response(self):
        """Every /step response must include a reward field — not None, not missing."""
        client.post("/reset?tier_filter=Easy")
        resp = client.post("/step", json={
            "command": "analyze_process",
            "params": {"process_name": "powershell"},
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "reward" in data, "reward field missing from /step response"
        assert data["reward"] is not None, "reward field is None"
        assert isinstance(data["reward"], (int, float)), (
            f"reward should be numeric, got {type(data['reward'])}"
        )

    def test_efficiency_bonus_in_grader_breakdown(self):
        """
        A perfect episode (correct verdict, ideal steps, good investigation)
        should show efficiency_bonus in the grader breakdown.
        """
        from server.grader import grade
        from models import LogTriageState, LogVerdict, AttackType, DifficultyTier
        # Simulate a really good agent on Easy (5 steps, all tools, correct everything)
        state = LogTriageState(
            episode_id="eff-bonus-test",
            incident_id="INC-EFF",
            alert_summary="Efficiency bonus test",
            primary_host="HOST-EFF",
            affected_hosts=["HOST-EFF"],
            step_count=5,    # under ideal_steps=6 for Easy
            max_steps=20,
            expected_verdict=LogVerdict.MALICIOUS,
            expected_attack_type=AttackType.C2_BEACON,
            difficulty_tier=DifficultyTier("Easy"),
            tools_used=["query_logs", "analyze_process", "get_host_summary", "trigger_backup"],
            backup_triggered_hosts=["HOST-EFF"],
            verdict_submitted=True,
            final_verdict=LogVerdict.MALICIOUS,
            final_attack_type=AttackType.C2_BEACON,
            final_affected_hosts=["HOST-EFF"],
            cumulative_reward=0.0,
        )
        result = grade(state)
        assert "efficiency_bonus" in result.breakdown, (
            "efficiency_bonus key missing from grader breakdown"
        )
        # Score should be high enough to trigger the bonus (>0.8 pre-bonus)
        # A perfect malicious episode scores: 0.30+0.25+0.20+0.15+0.10 = 1.00 before bonus
        assert result.breakdown["efficiency_bonus"] == 0.10, (
            f"Expected efficiency_bonus=0.10 for perfect episode, "
            f"got {result.breakdown['efficiency_bonus']}"
        )
# ---------------------------------------------------------------------------
# Phase 3.5 — Agentic Evaluation Tests
# ---------------------------------------------------------------------------

def test_10_consecutive_resets_produce_different_scenarios():
    """Verify reset() seed variance [PS-L84, L61]."""
    incident_ids = set()
    for _ in range(10):
        resp = client.post("/reset?tier_filter=all")
        assert resp.status_code == 200
        incident_ids.add(resp.json()["incident_id"])
    
    # 10 pulls from 340+ incidents should overwhelmingly produce > 1 unique id
    assert len(incident_ids) > 1

def test_done_true_rejects_further_steps():
    """Verify episode boundary [PS-L64]."""
    client.post("/reset")
    # End episode
    resp = client.post("/step", json={"command": "submit_verdict", "params": {"verdict": "benign"}})
    assert resp.status_code == 200
    assert resp.json()["done"] is True
    
    # Try step again
    resp2 = client.post("/step", json={"command": "query_logs", "params": {"query": "cmd"}})
    assert resp2.status_code == 400
    assert "Episode complete" in resp2.json()["detail"]

def test_reset_completely_clears_state():
    """Verify clean state [PS-L61]."""
    client.post("/reset")
    # Mutate state
    client.post("/step", json={"command": "query_logs", "params": {"query": "test"}})
    client.post("/step", json={"command": "trigger_backup", "params": {"host_id": "HOST"}})
    
    # Reset
    resp = client.post("/reset")
    assert resp.status_code == 200
    
    # Check state
    state = client.get("/state").json()
    assert state["step_count"] == 0
    assert len(state["tools_used"]) == 0
    assert len(state["backup_triggered_hosts"]) == 0
    assert state["verdict_submitted"] is False
    assert state["cumulative_reward"] == 0.0

# ---------------------------------------------------------------------------
# Phase 5 & 6 — Adversary Tampering & Network Graphs
# ---------------------------------------------------------------------------

def test_sensor_tampering_log_wipe_at_step_8():
    """Verify adversary wipes logs at step 8 on hard malicious scenarios."""
    from server.app import _ENV
    # We'll override the internal episode generator temporarily or just reset
    client.post("/reset?tier_filter=Hard")
    
    # Force malicious True and step_count to inside the engine
    import server.app
    ep = server.app._ENV._get_ep()
    ep["incident"]["is_malicious"] = True
    ep["step_count"] = 7
    ep["incident"]["difficulty_tier"] = "Hard"
    
    # Step 8 call
    resp = client.post("/step", json={"command": "query_logs", "params": {"query": "test"}})
    obs = resp.json()["observation"]
    assert obs["tool_result"] is not None
    assert "SENSOR TAMPERING DETECTED" in obs["tool_result"].get("note", "")
    assert len(obs["tool_result"]["matches"]) == 0
    
    # Verify state updated
    state = client.get("/state").json()
    assert state["logs_wiped"] is True

def test_network_graph_containment():
    """Verify isolation only grants bonus if logically connected."""
    import server.app
    client.post("/reset?tier_filter=Hard")
    ep = server.app._ENV._get_ep()
    ep["incident"]["is_malicious"] = True
    
    # Set up a fake connected graph
    primary = ep["incident"]["primary_host"]
    ep["network_graph"] = {primary: ["ADJACENT_HOST"], "ADJACENT_HOST": [primary]}
    
    # 1. Isolate an unconnected random host
    client.post("/step", json={"command": "isolate_host", "params": {"host": "RANDOM_OFFLINE_HOST"}})
    # 2. Submit verdict
    resp = client.post("/step", json={"command": "submit_verdict", "params": {"verdict": "malicious", "attack_type": "c2_beacon", "affected_hosts": [primary]}})
    obs = resp.json()["observation"]
    
    # We should NOT get the containment bonus because RANDOM_OFFLINE_HOST is not adj to primary
    info = resp.json().get("info", {})
    breakdown = info.get("breakdown", {})
    assert breakdown.get("containment_bonus", 0.0) == 0.0
    
    # Reset and test correct isolation
    client.post("/reset?tier_filter=Hard")
    ep = server.app._ENV._get_ep()
    ep["incident"]["is_malicious"] = True
    new_primary = ep["incident"]["primary_host"]
    ep["network_graph"] = {new_primary: ["ADJACENT_HOST"], "ADJACENT_HOST": [new_primary]}
    
    # Isolate the adjacent host
    resp1 = client.post("/step", json={"command": "isolate_host", "params": {"host": "ADJACENT_HOST"}})
    assert resp1.status_code == 200
    assert resp1.json()["observation"].get("error_message") is None
    
    resp2 = client.post("/step", json={"command": "submit_verdict", "params": {"verdict": "malicious", "attack_type": "c2_beacon", "affected_hosts": [new_primary]}})
    assert resp2.status_code == 200
    
    obs = resp2.json()["observation"]
    info = resp2.json().get("info", {})
    breakdown = info.get("breakdown", {})
    # Should get bonus!
    assert breakdown.get("containment_bonus", 0.0) == 0.15
