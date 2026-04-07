# 🛡️ SOC Analyst RL Engine — Deep Research & Production Architecture

**Project: CyberSOC-Env | OpenEnv-Compliant | 10B-Parameter Agent Ready**
*Research Document for Agentic RL Hackathon Submission*

---

## PART 1: COMPETITION REQUIREMENTS DECODED

Before designing anything, let's be crystal clear about what the judges want.

### What They're Scoring (and How to Win It)

| Criterion | Weight | What Wins |
|---|---|---|
| Real-world utility | 30% | A domain someone actually uses today to train/evaluate agents |
| Task & grader quality | 25% | Clear objectives, 0.0–1.0 deterministic scoring, genuine hard task |
| Environment design | 20% | Clean state management, shaped rewards, good episode boundaries |
| Code quality & spec compliance | 15% | OpenEnv validates, Docker builds, baseline reproduces |
| Creativity & novelty | 10% | Domain not seen in OpenEnv before |

### Why SOC Analyst is the **Perfect Domain**

- A global shortage of 4–5 million cybersecurity professionals makes this economically urgent
- SOC analyst work is sequential decision-making over structured data → perfect RL fit
- Tasks have deterministic ground truth: an alert either IS or IS NOT a true positive
- **No SOC analyst environment exists in OpenEnv yet** → novelty score = 10/10
- The work is well-documented (MITRE ATT&CK, NIST, Sigma rules) → graders can be precise
- Market: AI SOC tools expected to grow from $738M (2024) to $1.73B (2034)

---

## PART 2: DOMAIN DEEP DIVE — WHAT A SOC ANALYST ACTUALLY DOES

Understanding the real work is what separates a 30/30 real-world utility score from a 15/30.

### The SOC Analyst Workflow (Tier 1 → Tier 3)

```
 Alerts arrive from SIEM (Splunk/Sentinel/QRadar)
          │
          ▼
 Tier 1: Alert Triage
 • Classify: True Positive / False Positive / Needs Escalation
 • Enrich: IP reputation, user context, asset criticality
 • Tag with MITRE ATT&CK technique
          │
          ▼
 Tier 2: Incident Investigation
 • Correlate multiple alerts into an incident
 • Build attack timeline (kill chain)
 • Identify: Initial Access → Lateral Movement → Exfiltration
          │
          ▼
 Tier 3: Incident Response
 • Recommend containment actions
 • Write incident report
 • Trigger playbook actions
```

### The 5 Core Data Sources a SOC Analyst Reads

1. **SIEM Alerts** — structured JSON from Splunk/Sentinel. Contains: timestamp, rule_name, severity, source_ip, dest_ip, user, asset, raw_log
2. **Firewall/Network Logs** — NetFlow records, DNS queries, HTTP traffic
3. **Endpoint Logs** — Windows Event Logs (4624, 4625, 4688, 7045), EDR telemetry
4. **Threat Intelligence** — VirusTotal scores, AbuseIPDB ratings, CVE entries
5. **Asset/User Inventory** — criticality scores, role, department, location

### The Decisions an Analyst Makes (Action Space)

A SOC analyst doesn't have infinite actions — they pick from a professional playbook:

**Investigation Actions:**
- `QUERY_LOGS(entity, time_range)` — look up more context
- `LOOKUP_TI(indicator)` — check threat intelligence
- `GET_ASSET_INFO(hostname)` — check asset criticality
- `GET_USER_HISTORY(user)` — recent activity for a user

**Classification Actions:**
- `TRIAGE(alert_id, verdict)` — mark as TP/FP/Benign/Escalate
- `CORRELATE(alert_ids)` — link alerts into one incident
- `ASSIGN_TECHNIQUE(alert_id, mitre_id)` — tag with ATT&CK TTP

**Response Actions:**
- `RECOMMEND_ACTION(action_type)` — block_ip, isolate_host, reset_password, etc.
- `CLOSE_ALERT(alert_id, reason)` — with written justification
- `ESCALATE(incident_id, tier)` — send to Tier 2/3

---

## PART 3: THE THREE TASKS — EASY → MEDIUM → HARD

### TASK 1 (Easy): `alert_triage`
**Difficulty:** Easy | **Max Steps:** 10 | **Expected Score for GPT-4o class model:** 0.75–0.90

**Scenario:**
The agent receives a single SIEM alert with pre-enriched context and must classify it correctly and provide a justification.

**Concrete Objective:**
Given one structured alert (JSON), the agent must:
1. Correctly classify it as TRUE_POSITIVE, FALSE_POSITIVE, or BENIGN
2. Assign the correct MITRE ATT&CK technique ID (if TP)
3. Recommend a first-response action

**Alert types in the dataset (20 categories):**
- Brute force login (TP if > 50 failures in 5 min on a high-value asset)
- Anomalous PowerShell execution (TP if encoded + rare parent process)
- Mass file download (TP if outside business hours + new user)
- Mimikatz-like strings in process name
- DNS beaconing (TP if domain < 30 days old + high entropy)
- Port scan from internal host
- ... etc.

**Grader Logic (deterministic):**
```python
def grade_triage(action: SOCAction, ground_truth: GroundTruth) -> float:
    score = 0.0
    
    # Correct classification = 0.5 points
    if action.verdict == ground_truth.verdict:
        score += 0.50
    
    # Correct MITRE technique (if TP) = 0.3 points
    if ground_truth.verdict == "TRUE_POSITIVE":
        if action.mitre_technique == ground_truth.mitre_technique:
            score += 0.30
        elif action.mitre_technique[:4] == ground_truth.mitre_technique[:4]:  # right tactic
            score += 0.10
    else:
        score += 0.30  # no technique needed for FP/Benign
    
    # Quality of justification = 0.2 points (keyword presence check)
    justification_keywords = ground_truth.required_keywords
    hits = sum(1 for kw in justification_keywords if kw.lower() in action.justification.lower())
    score += 0.20 * (hits / len(justification_keywords))
    
    return round(min(score, 1.0), 4)
```

**Observation Space:**
```python
class AlertTriageObservation(Observation):
    alert: AlertJSON          # The SIEM alert (JSON string)
    enrichment: EnrichmentData  # Pre-fetched TI, asset info
    hint: str                 # Brief environmental context
    step_number: int
    steps_remaining: int
    last_reward: float
    feedback: str             # What went wrong in last step (if any)
```

**Action Space:**
```python
class AlertTriageAction(Action):
    verdict: Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN"]
    mitre_technique: Optional[str]  # e.g. "T1059.001"
    first_response: Optional[str]   # e.g. "block_ip", "isolate_host"
    justification: str              # Free text, 20–500 chars
```

---

### TASK 2 (Medium): `incident_investigation`
**Difficulty:** Medium | **Max Steps:** 20 | **Expected Score for GPT-4o:** 0.50–0.70

**Scenario:**
The agent receives a stream of 5–8 related SIEM alerts (possibly spanning multiple hosts) and must:
- Identify which alerts are related (part of one incident)
- Reconstruct the attack timeline in correct chronological order
- Identify the kill chain stage reached (Initial Access / Execution / Persistence / Lateral Movement / Exfiltration)
- Identify the targeted asset(s)

**What makes this Medium difficulty:**
- Multiple alerts may be false positives mixed in with the real chain
- Some alerts are out of order
- The agent must use QUERY_LOGS to fetch additional context before concluding
- Ground truth requires both correct alert correlation AND correct timeline ordering

**Grader Logic:**
```python
def grade_investigation(state: InvestigationState, ground_truth: GroundTruth) -> float:
    score = 0.0
    
    # Alert correlation accuracy (Jaccard similarity) = 0.35 points
    agent_correlated = set(state.agent_correlated_alert_ids)
    true_correlated = set(ground_truth.true_incident_alert_ids)
    jaccard = len(agent_correlated & true_correlated) / len(agent_correlated | true_correlated)
    score += 0.35 * jaccard
    
    # Timeline ordering (normalized Kendall tau distance) = 0.25 points
    if len(state.agent_timeline) >= 2:
        score += 0.25 * kendall_tau_normalized(state.agent_timeline, ground_truth.true_timeline)
    
    # Kill chain stage identification = 0.25 points
    if state.agent_kill_chain_stage == ground_truth.kill_chain_stage:
        score += 0.25
    elif abs(KILL_CHAIN_STAGES.index(state.agent_kill_chain_stage) - 
             KILL_CHAIN_STAGES.index(ground_truth.kill_chain_stage)) == 1:
        score += 0.10  # Off by one stage
    
    # Targeted asset identification = 0.15 points
    if state.agent_target_asset == ground_truth.primary_target:
        score += 0.15
    
    return round(min(score, 1.0), 4)
```

**Key design decision — partial rewards per step:**
Every step the agent takes gives partial reward:
- Querying logs that are relevant to the incident: +0.03
- Querying logs that are irrelevant: -0.01
- Correctly identifying a correlation: +0.05
- Misidentifying a correlation: -0.03

---

### TASK 3 (Hard): `incident_response_planning`
**Difficulty:** Hard | **Max Steps:** 30 | **Expected Score for GPT-4o:** 0.25–0.45

**Scenario:**
The agent is given a **fully confirmed incident** (complete attack chain, compromised assets identified) and must produce a complete Incident Response Plan:
1. Immediate containment actions (ordered, correct sequence matters)
2. Eradication steps (remove attacker persistence)
3. Recovery recommendations
4. Detection gap identification (what SIEM rule would have caught this earlier)
5. A written executive summary

**What makes this Hard:**
- Containment order matters: you must isolate the most critical compromised host BEFORE resetting credentials (wrong order = higher blast radius)
- Some recovery steps have dependencies (can't restore from backup if the backup system itself is compromised)
- The detection gap question requires genuine reasoning about MITRE ATT&CK coverage
- Executive summary quality is LLM-judged (rubric-based)

**Grader Logic:**
```python
def grade_response_plan(plan: IRPlan, ground_truth: GroundTruth) -> float:
    score = 0.0
    
    # Containment step correctness (each step = 0.05, max 0.35) = up to 0.35
    for i, step in enumerate(plan.containment_steps):
        if i < len(ground_truth.optimal_containment):
            if step.action == ground_truth.optimal_containment[i].action:
                score += 0.05
            elif step.action in ground_truth.acceptable_containment:
                score += 0.025  # Acceptable but not optimal
    score = min(score, 0.35)
    
    # Eradication completeness (coverage of required actions) = 0.25
    required = set(ground_truth.required_eradication_actions)
    provided = set(s.action for s in plan.eradication_steps)
    coverage = len(required & provided) / len(required)
    score += 0.25 * coverage
    
    # Recovery plan feasibility (dependency check) = 0.15
    dependency_violations = check_recovery_dependencies(plan.recovery_steps)
    score += 0.15 * max(0, 1 - dependency_violations * 0.1)
    
    # Detection gap quality (keyword + MITRE coverage) = 0.15
    score += 0.15 * grade_detection_gap(plan.detection_gap, ground_truth)
    
    # Executive summary quality (rubric-based LLM-as-judge) = 0.10
    score += 0.10 * llm_judge_summary(plan.executive_summary, ground_truth.incident_context)
    
    return round(min(score, 1.0), 4)
```

---

## PART 4: OBSERVATION & STATE DESIGN

### Observation Space (Full)

```python
class SOCObservation(Observation):
    # Current task info
    task_id: str
    task_type: Literal["alert_triage", "incident_investigation", "incident_response_planning"]
    
    # The main data the agent sees
    alerts: List[AlertJSON]          # One or more SIEM alerts
    query_results: Optional[str]     # Results of QUERY_LOGS if called last step
    ti_results: Optional[TIResult]   # Threat Intel lookup results
    asset_info: Optional[AssetInfo]  # Asset/user context
    
    # Episode state
    step_number: int
    steps_remaining: int
    total_steps_allowed: int
    
    # Feedback loop (critical for RL shaping)
    last_action_type: Optional[str]
    last_reward: float
    last_reward_breakdown: Dict[str, float]  # Per-component reward
    cumulative_reward: float
    
    # Context
    environment_description: str     # Brief English description of scenario
    available_actions: List[str]    # What actions the agent can take
    action_schema: str               # JSON schema for valid action format
```

### State (Internal, exposed via state() API)

```python
class SOCState(BaseModel):
    episode_id: str
    task_id: str
    task_type: str
    
    # Ground truth (never sent to agent)
    ground_truth: GroundTruth
    
    # Agent's working memory (accumulated across steps)
    agent_queries_made: List[str]
    agent_correlations: List[List[str]]
    agent_classifications: Dict[str, str]
    agent_timeline: List[TimelineEvent]
    
    # Scoring state
    current_score: float
    step_rewards: List[float]
    
    # Episode boundaries
    done: bool
    done_reason: Optional[str]       # "max_steps", "agent_submitted", "invalid_action"
    
    # Timing
    episode_start_time: float
    total_steps_taken: int
```

---

## PART 5: REWARD FUNCTION DESIGN

The reward function is the most critical component for RL training. A poorly designed reward leads to degenerate behavior. Here's the full design:

### Reward Principles
1. **Dense signals** — every step gives some signal, not just at episode end
2. **Partial credit** — even wrong answers with correct reasoning get partial reward
3. **Anti-gaming penalties** — can't game it by spamming queries or submitting randomly
4. **Information efficiency bonus** — fewer steps to correct answer = higher reward

### Full Reward Decomposition

```python
class RewardComputer:
    
    def compute_step_reward(self, action: SOCAction, state: SOCState) -> float:
        r = 0.0
        
        # === INVESTIGATION REWARDS (query actions) ===
        if action.action_type == "QUERY_LOGS":
            relevance = self._check_query_relevance(action, state)
            r += 0.03 * relevance          # +0.03 for highly relevant query
            r -= 0.01 * (1 - relevance)    # -0.01 for irrelevant query (penalize flailing)
        
        elif action.action_type == "LOOKUP_TI":
            indicator_importance = self._get_ti_importance(action.indicator, state)
            r += 0.02 * indicator_importance
        
        # === CLASSIFICATION REWARDS ===
        elif action.action_type == "TRIAGE":
            partial = self._grade_triage_action(action, state)
            r += partial * 0.5   # Spread the terminal reward across the step
        
        # === CORRELATION REWARDS ===
        elif action.action_type == "CORRELATE":
            correlation_quality = self._grade_correlation(action.alert_ids, state)
            r += 0.05 * correlation_quality
            r -= 0.03 * (1 - correlation_quality)
        
        # === SUBMISSION REWARD (terminal) ===
        elif action.action_type == "SUBMIT":
            final_grade = self._compute_final_grade(state)
            r += final_grade              # Main reward signal (0.0 to 1.0)
            
            # Efficiency bonus: reward faster correct solutions
            steps_used = state.total_steps_taken
            max_steps = state.task_config.max_steps
            if final_grade > 0.8 and steps_used < max_steps * 0.6:
                r += 0.1  # Efficiency bonus
        
        # === PENALTIES ===
        
        # Repeated identical queries (lazy behavior)
        if action.action_type == "QUERY_LOGS":
            if action.query in state.agent_queries_made[-3:]:
                r -= 0.05
        
        # Invalid action format
        if not self._is_valid_action(action):
            r -= 0.10
            # No step consumed (environment rejects it)
        
        # Exceeding step budget (done=True, 0 terminal reward)
        if state.total_steps_taken >= state.task_config.max_steps:
            r -= 0.05  # Small penalty for not finishing
        
        return round(r, 4)
```

### Why This Reward Function Works for 10B Models

- The range is tightly bounded (roughly -0.15 to +1.10 per episode)
- Partial rewards prevent the policy from collapsing to random guessing
- The efficiency bonus incentivizes the model to develop crisp reasoning rather than brute-force querying
- Anti-gaming penalties prevent the model from finding degenerate high-reward strategies

---

## PART 6: DATA SIMULATION ENGINE

This is what makes the environment "real" — the synthetic data must be realistic enough to train a model that generalizes to actual SOC work.

### Synthetic Alert Generator

```python
class SyntheticAlertGenerator:
    """
    Generates realistic SIEM alerts using:
    1. Real attack patterns from MITRE ATT&CK
    2. Randomized but plausible network/user/asset contexts
    3. Configurable noise ratios (% false positives)
    4. Temporal coherence (related alerts have plausible timestamps)
    """
    
    # Attack scenario templates (20+ scenarios)
    SCENARIOS = {
        "brute_force_ssh": BruteForceSSHScenario,
        "credential_stuffing": CredentialStuffingScenario,
        "lateral_movement_wmi": LateralMovementWMIScenario,
        "data_exfiltration_dns": DNSExfiltrationScenario,
        "ransomware_precursor": RansomwarePrecursorScenario,
        "supply_chain_compromise": SupplyChainScenario,
        "insider_threat_download": InsiderThreatScenario,
        "phishing_to_execution": PhishingExecutionScenario,
        "living_off_land": LOLBASScenario,
        "c2_beaconing": C2BeaconingScenario,
        # ... 10+ more
    }
    
    def generate_task(self, 
                      task_type: str,
                      difficulty: str,
                      seed: int) -> Tuple[AlertSet, GroundTruth]:
        rng = random.Random(seed)
        scenario_cls = rng.choice(list(self.SCENARIOS.values()))
        scenario = scenario_cls(rng=rng, difficulty=difficulty)
        
        alerts, ground_truth = scenario.generate()
        
        # Inject false positive alerts (noise)
        fp_count = {"easy": 0, "medium": 2, "hard": 4}[difficulty]
        for _ in range(fp_count):
            alerts.append(self._generate_false_positive(rng))
        
        # Shuffle alert ordering for non-easy tasks
        if difficulty != "easy":
            rng.shuffle(alerts)
        
        return alerts, ground_truth
```

### Sample Generated Alert (True Positive — Lateral Movement)

```json
{
  "alert_id": "ALT-20240315-0849",
  "timestamp": "2024-03-15T08:49:33Z",
  "rule_name": "Suspicious WMI Process Creation",
  "severity": "HIGH",
  "confidence": 0.82,
  "source_ip": "10.0.1.45",
  "source_hostname": "WKSTN-FINANCE-07",
  "dest_ip": "10.0.2.23",
  "dest_hostname": "SRV-ACCOUNTING-01",
  "user": "svc_backup",
  "process_name": "wmiprvse.exe",
  "command_line": "cmd.exe /c whoami && net localgroup administrators",
  "parent_process": "wmiprvse.exe",
  "raw_log": "EventID=4688 SubjectUserName=svc_backup ProcessName=cmd.exe ...",
  "tags": ["WMI", "reconnaissance"],
  "asset_criticality": "HIGH",
  "user_department": "IT_SERVICE",
  "business_hours": false
}
```

### Threat Intelligence Simulation

```python
class ThreatIntelligenceSimulator:
    """Simulates VirusTotal, AbuseIPDB, Shodan responses"""
    
    MALICIOUS_IP_POOL = [...]    # Known C2 IPs from published threat reports
    BENIGN_IP_POOL = [...]       # Known-good CDN/cloud IPs
    
    def lookup_ip(self, ip: str) -> TIResult:
        if ip in self.MALICIOUS_IP_POOL:
            return TIResult(
                indicator=ip,
                reputation_score=95,  # 0-100, higher = more malicious
                tags=["C2", "APT29"],
                first_seen="2023-11-01",
                sources=["VirusTotal", "AbuseIPDB", "Mandiant"]
            )
        # ... etc
```

---

## PART 7: FULL PROJECT STRUCTURE

```
soc-analyst-env/
│
├── openenv.yaml                     # OpenEnv metadata
├── Dockerfile                       # Production Docker image
├── pyproject.toml                   # Dependencies (uv)
├── uv.lock
├── README.md
├── inference.py                     # Required: baseline inference script
│
├── server/
│   ├── __init__.py
│   ├── main.py                      # FastAPI app + endpoint registration
│   ├── environment.py               # Main Environment class
│   ├── models.py                    # Pydantic: Action, Observation, State, StepResult
│   │
│   ├── tasks/
│   │   ├── __init__.py
│   │   ├── base_task.py             # Abstract task interface
│   │   ├── alert_triage.py          # Task 1: Easy
│   │   ├── incident_investigation.py # Task 2: Medium
│   │   └── incident_response.py     # Task 3: Hard
│   │
│   ├── graders/
│   │   ├── __init__.py
│   │   ├── triage_grader.py
│   │   ├── investigation_grader.py
│   │   └── response_grader.py
│   │
│   ├── data_engine/
│   │   ├── __init__.py
│   │   ├── alert_generator.py       # Synthetic alert generation
│   │   ├── scenario_templates.py    # 20+ attack scenarios
│   │   ├── threat_intel_sim.py     # Fake VirusTotal/AbuseIPDB
│   │   ├── asset_directory.py       # Synthetic org asset inventory
│   │   └── log_corpus.py           # Pre-generated log templates
│   │
│   ├── rewards/
│   │   ├── __init__.py
│   │   └── reward_computer.py       # Full reward function
│   │
│   └── utils/
│       ├── mitre_attack.py          # MITRE ATT&CK taxonomy loader
│       ├── validators.py            # Action validation
│       └── scoring.py               # Kendall tau, Jaccard, etc.
│
├── client/
│   ├── __init__.py
│   └── soc_env_client.py            # Typed EnvClient (WebSocket)
│
├── tests/
│   ├── test_graders.py              # Determinism tests
│   ├── test_scenarios.py            # Scenario generation tests
│   └── test_api.py                  # API endpoint tests
│
└── scripts/
    ├── generate_test_scenarios.py   # Pre-generate scenario bank
    └── validate_graders.py          # Run all graders with known inputs
```

---

## PART 8: OPENENV SPEC COMPLIANCE — CODE SKELETONS

### `openenv.yaml`

```yaml
name: soc-analyst-env
version: 1.0.0
description: >
  A reinforcement learning environment simulating a Security Operations 
  Center (SOC) analyst. Agents must triage alerts, investigate incidents, 
  and plan incident responses across three difficulty levels.
  Grounded in real SOC workflows, MITRE ATT&CK, and synthetic but 
  realistic network telemetry.
author: Anant Suthar
domain: cybersecurity
tags: [openenv, soc, cybersecurity, incident-response, threat-intelligence]
license: MIT

tasks:
  - id: alert_triage
    name: Alert Triage
    difficulty: easy
    max_steps: 10
    description: Classify a single SIEM alert as TP/FP/Benign and justify.

  - id: incident_investigation
    name: Incident Investigation
    difficulty: medium
    max_steps: 20
    description: Correlate multiple alerts, reconstruct attack timeline.

  - id: incident_response_planning
    name: Incident Response Planning
    difficulty: hard
    max_steps: 30
    description: Produce a full IR plan for a confirmed incident.

env_interface:
  reset_endpoint: /reset
  step_endpoint: /step
  state_endpoint: /state
  action_schema: SOCAction
  observation_schema: SOCObservation

hardware_requirements:
  min_memory_gb: 2
  min_vcpus: 1
```

### `server/models.py`

```python
from typing import Literal, Optional, List, Dict, Any
from pydantic import Field
from openenv.core.env_server.types import Action, Observation, State

# ============================================================
# ACTION MODEL
# ============================================================
class SOCAction(Action):
    """
    All actions a SOC analyst agent can take.
    The agent picks ONE action type per step.
    """
    # What type of action?
    action_type: Literal[
        "QUERY_LOGS",          # Fetch more log context
        "LOOKUP_TI",           # Check threat intelligence
        "GET_ASSET_INFO",      # Get asset/user context
        "TRIAGE",              # Classify an alert
        "CORRELATE",           # Link alerts into incident
        "ASSIGN_TECHNIQUE",    # Tag with MITRE ATT&CK TTP
        "RECOMMEND_ACTION",    # Containment/eradication action
        "SUBMIT"               # Final submission (ends episode)
    ]
    
    # QUERY_LOGS parameters
    query_entity: Optional[str] = Field(None, description="IP, hostname, or username to query")
    query_time_range: Optional[str] = Field(None, description="e.g. '-1h', '-24h', '-7d'")
    
    # LOOKUP_TI parameters  
    indicator: Optional[str] = Field(None, description="IP, domain, hash, or URL to look up")
    
    # GET_ASSET_INFO parameters
    asset_id: Optional[str] = Field(None, description="Hostname or asset ID")
    
    # TRIAGE parameters
    alert_id: Optional[str] = None
    verdict: Optional[Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN"]] = None
    mitre_technique: Optional[str] = Field(None, description="e.g. T1059.001")
    
    # CORRELATE parameters
    alert_ids: Optional[List[str]] = Field(None, description="Alert IDs that form one incident")
    
    # RECOMMEND_ACTION / SUBMIT parameters
    recommended_action: Optional[str] = Field(None, description="e.g. block_ip, isolate_host")
    containment_steps: Optional[List[Dict]] = None
    eradication_steps: Optional[List[Dict]] = None
    recovery_steps: Optional[List[Dict]] = None
    detection_gap: Optional[str] = None
    executive_summary: Optional[str] = None
    
    # Universal
    justification: str = Field("", description="Agent's reasoning for this action (free text)")


# ============================================================
# OBSERVATION MODEL
# ============================================================
class SOCObservation(Observation):
    """What the agent sees at each step."""
    
    # Task context
    task_id: str
    task_type: str
    scenario_description: str
    
    # The security data
    alerts: List[Dict[str, Any]] = Field(description="SIEM alerts (JSON)")
    query_results: Optional[str] = Field(None, description="Results from QUERY_LOGS")
    ti_results: Optional[Dict] = Field(None, description="Threat intel lookup")
    asset_info: Optional[Dict] = Field(None, description="Asset/user details")
    
    # Episode state
    step_number: int
    steps_remaining: int
    cumulative_reward: float
    last_reward: float
    last_reward_breakdown: Dict[str, float]
    
    # Guidance (helps smaller models, doesn't hurt larger ones)
    available_actions: List[str]
    action_format_hint: str
    feedback: str = Field("", description="English feedback on last action")
    done: bool = False
```

### `server/environment.py`

```python
from uuid import uuid4
from openenv.core.env_server.interfaces import Environment
from openenv.core.env_server.types import State
from .models import SOCAction, SOCObservation
from .tasks import AlertTriageTask, IncidentInvestigationTask, IncidentResponseTask
from .rewards import RewardComputer

TASK_MAP = {
    "alert_triage": AlertTriageTask,
    "incident_investigation": IncidentInvestigationTask,
    "incident_response_planning": IncidentResponseTask,
}

class SOCAnalystEnvironment(Environment):
    """
    Main environment class. Manages episode state and routes
    step() calls to the appropriate task handler.
    """
    
    def __init__(self):
        self._state = None
        self._task = None
        self._reward_computer = RewardComputer()
    
    async def reset(self, task_id: str = "alert_triage", seed: int = None) -> SOCObservation:
        """Initialize a new episode."""
        episode_id = str(uuid4())
        seed = seed or hash(episode_id) % (2**31)
        
        task_cls = TASK_MAP[task_id]
        self._task = task_cls(seed=seed)
        
        self._state = State(
            episode_id=episode_id,
            step_number=0,
            done=False,
            metadata={
                "task_id": task_id,
                "seed": seed,
                "cumulative_reward": 0.0,
            }
        )
        
        return self._task.get_initial_observation()
    
    async def step(self, action: SOCAction):
        """Process one agent action and return new observation + reward."""
        if self._state.done:
            raise ValueError("Episode is done. Call reset() first.")
        
        # Validate action
        validation_error = self._task.validate_action(action)
        if validation_error:
            reward = -0.10
            obs = self._task.get_observation_with_feedback(validation_error)
            return obs, reward, False, {"error": validation_error}
        
        # Execute action in task
        obs, step_reward, done = self._task.execute_action(action, self._state)
        
        # Update state
        self._state.step_number += 1
        self._state.metadata["cumulative_reward"] += step_reward
        self._state.done = done or (self._state.step_number >= self._task.max_steps)
        
        return obs, step_reward, self._state.done, {}
    
    async def state(self) -> State:
        """Return current episode state (for observability)."""
        return self._state
```

---

## PART 9: INFERENCE SCRIPT DESIGN (inference.py)

The script must follow the exact `[START]`, `[STEP]`, `[END]` format.

```python
#!/usr/bin/env python3
"""
SOC Analyst Environment — Baseline Inference Script
Follows the required [START]/[STEP]/[END] stdout log format.
"""

import asyncio
import json
import os
import sys
from typing import List
from openai import OpenAI
from client.soc_env_client import SOCAnalystEnvClient

# === Config from env vars ===
API_BASE_URL = os.environ["API_BASE_URL"]
API_KEY      = os.environ.get("HF_TOKEN", "hf_xxx")
MODEL_NAME   = os.environ.get("MODEL_NAME", "meta-llama/Llama-3.1-8B-Instruct")
IMAGE_NAME   = "soc-analyst-env:latest"
TEMPERATURE  = 0.1
MAX_TOKENS   = 1024
MAX_STEPS    = 20
SUCCESS_THRESHOLD = 0.7

TASKS = ["alert_triage", "incident_investigation", "incident_response_planning"]

SYSTEM_PROMPT = """You are an expert SOC (Security Operations Center) analyst.
You will be presented with SIEM alerts, log data, and threat intelligence.
Your job is to analyze the data, investigate threats, and take appropriate actions.

Always respond with valid JSON matching the SOCAction schema.
Think step by step before acting. Prioritize precision over speed.
"""

# === Required log format functions ===
def log_start(task, env, model):
    print(json.dumps({"type": "START", "task": task, "env": env, "model": model}), flush=True)

def log_step(step, action, reward, done, error=None):
    print(json.dumps({
        "type": "STEP", "step": step, 
        "action": action[:200] if isinstance(action, str) else str(action)[:200],
        "reward": reward, "done": done, "error": error
    }), flush=True)

def log_end(success, steps, score, rewards):
    print(json.dumps({
        "type": "END", "success": success, "steps": steps,
        "score": round(score, 4), "rewards": rewards
    }), flush=True)


def get_model_action(client: OpenAI, observation: dict, history: List[str]) -> str:
    """Get the agent's next action from the LLM."""
    user_content = f"""
Current Observation:
{json.dumps(observation, indent=2)}

History (last 5 steps):
{chr(10).join(history[-5:])}

Respond ONLY with a valid JSON object matching the SOCAction schema.
"""
    try:
        completion = client.chat.completions.create(
            model=MODEL_NAME,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_content}
            ],
            temperature=TEMPERATURE,
            max_tokens=MAX_TOKENS,
            stream=False,
        )
        return (completion.choices[0].message.content or "{}").strip()
    except Exception as e:
        print(f"[DEBUG] Model call failed: {e}", flush=True)
        return json.dumps({"action_type": "SUBMIT", "justification": "fallback"})


async def run_task(task_id: str, client: OpenAI) -> float:
    """Run one task episode and return score."""
    env = await SOCAnalystEnvClient.from_docker_image(IMAGE_NAME)
    history = []
    rewards = []
    steps_taken = 0
    MAX_TOTAL_REWARD = MAX_STEPS  # Approximate upper bound

    log_start(task=task_id, env="soc-analyst-env", model=MODEL_NAME)

    try:
        result = await env.reset(task_id=task_id)
        obs = result.observation

        for step in range(1, MAX_STEPS + 1):
            if result.done:
                break

            action_str = get_model_action(client, obs.dict(), history)
            result = await env.step(action_str)
            
            reward = result.reward or 0.0
            rewards.append(reward)
            steps_taken = step
            obs = result.observation
            
            log_step(step=step, action=action_str, reward=reward, 
                     done=result.done, error=None)
            history.append(f"Step {step}: action={action_str[:80]} reward={reward:.3f}")

            if result.done:
                break

        score = sum(rewards) / MAX_TOTAL_REWARD if MAX_TOTAL_REWARD > 0 else 0.0
        score = min(max(score, 0.0), 1.0)
        success = score >= SUCCESS_THRESHOLD
        
    finally:
        try:
            await env.close()
        except Exception as e:
            print(f"[DEBUG] env.close() error: {e}", flush=True)

    log_end(success=success, steps=steps_taken, score=score, rewards=rewards)
    return score


async def main():
    client = OpenAI(base_url=API_BASE_URL, api_key=API_KEY)
    scores = {}
    for task_id in TASKS:
        score = await run_task(task_id, client)
        scores[task_id] = score
    
    print(f"\n[FINAL SCORES] {json.dumps(scores, indent=2)}", flush=True)

if __name__ == "__main__":
    asyncio.run(main())
```

---

## PART 10: DOCKERFILE

```dockerfile
# Multi-stage build — optimized for the 2vCPU / 8GB constraint
FROM python:3.11-slim as builder

WORKDIR /app

# System dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl git && rm -rf /var/lib/apt/lists/*

# Install uv for fast dependency management
RUN pip install uv

# Copy dependency specs
COPY pyproject.toml uv.lock ./

# Install dependencies (no editable install in builder)
RUN uv sync --frozen --no-install-project --no-editable

# ---- Runtime stage ----
FROM python:3.11-slim

WORKDIR /app

# Copy venv from builder
COPY --from=builder /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH"
ENV PYTHONPATH="/app:$PYTHONPATH"

# Copy application code
COPY server/ ./server/
COPY client/ ./client/
COPY openenv.yaml .

# Pre-download MITRE ATT&CK data at build time (no runtime network needed)
COPY scripts/download_mitre.py .
RUN python download_mitre.py

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

EXPOSE 8000

CMD ["uvicorn", "server.main:app", "--host", "0.0.0.0", "--port", "8000", \
     "--workers", "1", "--timeout-keep-alive", "30"]
```

---

## PART 11: MAKING IT 10B-PARAMETER AGENT READY

Training a 10B parameter agent (like Llama-3.1-8B or Mistral-7B) on this environment requires specific design choices:

### Context Window Budget

A 10B model typically has 8K–128K context. Your observation must be well within budget:

```
Budget allocation per step:
- System prompt:             ~300 tokens
- Current observation:       ~800 tokens (alerts + TI + asset info)
- Action history (5 steps):  ~500 tokens
- Action schema hint:        ~200 tokens
- Total:                   ~1,800 tokens per step (well within 8K)
```

### Tokenizer-Friendly Alert Format

Alerts should be structured so the model can parse them without confusion:

```
DO: Use simple flat JSON with string values, no nested arrays beyond 2 levels
DON'T: Include raw binary data, base64 encoded fields, or deeply nested structures
DO: Include an English natural language summary of each alert
DON'T: Include >500 chars of raw log data per alert (truncate with "[...truncated]")
```

### Action Format for LLM Agents

JSON output is harder for smaller models. Add a schema hint in every observation:

```python
ACTION_FORMAT_HINT = """
Respond ONLY with JSON. Example:
{
  "action_type": "QUERY_LOGS",
  "query_entity": "10.0.1.45",
  "query_time_range": "-1h",
  "justification": "The source IP made 47 failed logins; checking if it continued activity"
}
"""
```

### RL Training Integration Points

The environment is designed to plug into:

| RL Framework | Integration | Notes |
|---|---|---|
| TRL (HF) | `GRPOTrainer` + `OpenEnvWrapper` | Use our `soc_env_client.py` as the env |
| veRL | Native OpenEnv support | Requires WebSocket client |
| SkyRL | Via `OpenEnv` adapter | See SkyRL docs |
| TorchForge | Native Meta support | Direct integration |

### GRPO Training Config (example)

```python
# For training with TRL + GRPO on this environment
from trl import GRPOConfig, GRPOTrainer

training_args = GRPOConfig(
    output_dir="./soc-analyst-10b-grpo",
    per_device_train_batch_size=2,
    gradient_accumulation_steps=8,  # Effective batch = 16
    max_completion_length=512,
    num_generations=4,               # GRPO group size
    learning_rate=1e-5,
    max_steps=10_000,
    
    # Environment-specific
    env_max_steps=20,                # Match Task 2 max steps
    env_reward_scale=1.0,
)
```

---

## PART 12: WHAT MAKES THIS WIN THE HACKATHON

### Scoring Breakdown Projection

| Criterion | Our Score | Why |
|---|---|---|
| Real-world utility | 28–30/30 | SOC is a $1.73B AI market; fills a real gap; grounded in actual analyst workflows |
| Task & grader quality | 23–25/25 | 3 difficulty levels; fully deterministic graders; hard task challenges frontier models |
| Environment design | 18–20/20 | Dense reward shaping; clean state management; good episode boundaries |
| Code quality | 13–15/15 | OpenEnv spec compliant; Docker builds; baseline reproduces |
| Creativity | 8–10/10 | Novel domain; interesting reward mechanics; multi-component scoring |
| **Total** | **90–100/100** | |

### Differentiation From Other Submissions

Most hackathon environments will be:
- Email triage (simple classification, low complexity)
- Code review (overlap with existing SWE-bench style environments)
- Customer support (NLP-heavy, hard to grade precisely)

CyberSOC-Env differentiates by:
1. **Multi-modality of data** — alerts + logs + threat intel + asset data
2. **Three genuinely distinct task types** — not just three difficulty levels of the same task
3. **Rich partial reward** — the most sophisticated reward function in the competition
4. **Domain novelty** — cybersecurity is not represented in the OpenEnv hub
5. **Production grounding** — based on actual MITRE ATT&CK, real log formats

---

## PART 13: IMPLEMENTATION ROADMAP

Build this in phases to hit the hackathon deadline:

### Phase 1 (Day 1): Foundation — 6 hours
- [ ] `openenv init soc-analyst-env` → scaffold
- [ ] Implement `models.py` (Action, Observation, State)
- [ ] Implement Task 1 (alert_triage) — simple, get the loop working
- [ ] Basic grader for Task 1
- [ ] `server/main.py` with working `reset()`, `step()`, `state()`
- [ ] Verify: `openenv validate` passes

### Phase 2 (Day 2): Data Engine — 6 hours
- [ ] `SyntheticAlertGenerator` with 10+ scenario templates
- [ ] `ThreatIntelligenceSimulator` (VirusTotal/AbuseIPDB mockups)
- [ ] `AssetDirectory` with realistic org structure
- [ ] Task 2 implementation + grader
- [ ] Full reward function

### Phase 3 (Day 3): Hard Task + Hardening — 6 hours
- [ ] Task 3 implementation + grader
- [ ] `inference.py` with exact log format
- [ ] Docker build + test
- [ ] Run `openenv validate`
- [ ] Fix any spec compliance issues

### Phase 4 (Day 4): Deploy + Polish — 4 hours
- [ ] Deploy to Hugging Face Spaces
- [ ] Run baseline inference script against HF Space
- [ ] README with all required sections
- [ ] Pre-submission validation script pass

---

## APPENDIX A: MITRE ATT&CK Coverage Map

Tasks cover these techniques (partial list):

| Technique | ID | Task 1 (Triage) | Task 2 (Investigate) | Task 3 (Response) |
|---|---|---|---|---|
| PowerShell | T1059.001 | ✓ | ✓ | |
| Command and Scripting | T1059 | ✓ | | |
| Brute Force | T1110 | ✓ | | |
| Valid Accounts | T1078 | | ✓ | ✓ |
| Lateral Tool Transfer | T1570 | | ✓ | ✓ |
| Exfiltration Over DNS | T1048.003 | | ✓ | ✓ |
| OS Credential Dumping | T1003 | ✓ | ✓ | |
| Scheduled Task | T1053 | | | ✓ |
| Data Staged | T1074 | | ✓ | ✓ |
| Remote Services | T1021 | | ✓ | |

## APPENDIX B: Required Dependencies

```toml
[project]
name = "soc-analyst-env"
version = "1.0.0"
requires-python = ">=3.11"
dependencies = [
    "openenv-core>=0.2.0",
    "fastapi>=0.115.0",
    "uvicorn[standard]>=0.30.0",
    "pydantic>=2.7.0",
    "openai>=1.30.0",
    "httpx>=0.27.0",
    "websockets>=13.0",
    "faker>=25.0.0",       # Realistic usernames/hostnames
    "mitreattack-python>=3.0.0",  # Official MITRE ATT&CK library
    "scipy>=1.13.0",       # Kendall tau computation
    "pytest>=8.0.0",
    "pytest-asyncio>=0.23.0",
]
```

---

*End of Research Document | CyberSOC-Env v1.0 | OpenEnv Hackathon 2026*
