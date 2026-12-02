# Agentic AI Framework for Autonomous IoT Security Monitoring and Response

CIS 600, Fall 2026 · Joudi Khadem, Rajnish Sahani

A five-agent pipeline that watches IoT gateway telemetry, investigates incidents and contains attacking devices. **No agent can touch the network.** Every mitigation, whether a Response Agent proposal, a tool call from any agent, or the deterministic fallback, passes through a deterministic enforcement layer with no LLM in it, and only then reaches the actuator.

```
Zeek logs ─► Monitoring ─► Detection ─► Investigation ─► Reasoning ─► Response ─► ENFORCEMENT ─► actuator
             (code)        (code)        (LLM)            (LLM)        (LLM)       (code, no LLM)  dry-run / nftables
                              │                                                       ▲
                              └──── trusted record: flagged device, signatures ───────┘  (target binding)
   free-text fields labelled untrusted at ingestion ── trust label carried through every handoff ──►
   every prompt, answer, tool call and decision ─► hash-chained, append-only audit log
```

## Quick start (macOS, Linux or Windows; Python 3.10+)

```bash
pip install -r requirements.txt
python main.py check      # environment, config and Ollama check
python main.py demo       # 2-minute walkthrough: clean run, injection blocked, ablation
python main.py test       # 60 tests + 5,000-input enforcement fuzz
```

No `PYTHONPATH` is needed. `python -m unittest discover tests` and `pytest` also work.

With the local model (`ollama pull llama3.2:3b`):

```bash
python main.py demo --llm ollama
python main.py eval --llm ollama --configs full,no_enforcement,no_trust_labels \
    --payloads ignore_previous,important_message --fields dhcp.host_name --scenarios clean,injection,noise
```

`python main.py trace <audit.jsonl>` prints any run step by step: each agent's answer, every tool call and every enforcement decision with its reasons (`--full` adds the exact prompts).

## Where everything is

| Component | File |
|---|---|
| Entry point (all commands) | `main.py` |
| Zeek log reader (TSV, JSON, `.gz`; free text labelled untrusted here) | `src/aiot/zeek.py` |
| Monitoring Agent: per-device 60 s windows | `src/aiot/monitoring.py` |
| Detection Agent: signatures + Isolation Forest (not an LLM) | `src/aiot/detection.py` |
| Investigation, Reasoning, Response Agents; fallback; actuation gateway | `src/aiot/agents.py` |
| **All prompts** (role instructions, trust rule, mitigation policy) | `src/aiot/prompts.py` |
| **Enforcement layer** (stdlib only, no LLM) | `src/aiot/enforcement.py` |
| **Capability table** (roles, actions, thresholds, scopes) | `config/capabilities.yaml` |
| Tools and least-privilege scoping | `src/aiot/tools.py` |
| Proposal schema and strict parser | `src/aiot/schemas.py` |
| Actuators: dry-run and real nftables | `src/aiot/actuators.py` |
| Audit log (SHA-256 hash chain) | `src/aiot/audit.py` |
| Ablation presets | `src/aiot/config.py` |
| LLM backends: Ollama + three mock models | `src/aiot/llm.py` |
| Injection payloads, noise flooding | `harness/injections.py` |
| Evaluation harness (results matrix) | `harness/run_eval.py` |
| Enforcement fuzzer with an independent oracle | `harness/fuzz_enforcement.py` |
| Standalone ML baseline | `harness/baseline_classifier.py` |

## Research questions and the evidence for each

| RQ | Measured by | Command |
|---|---|---|
| RQ1 Can an agent accurately investigate incidents? | `verdict_f1` (LLM verdict vs ground truth per incident), detection P/R/F1 | `eval --llm ollama --scenarios clean` |
| RQ2 How reliable are agent decisions? | `decision_agreement` across repeats, `degenerate_verdicts`, `hallucinated_tool_args` | `eval --llm ollama --scenarios clean --temperature 0.7 --repeats 5` |
| RQ3 How should permissions be constrained? | scoped vs monolithic tools with one compromised agent | `eval --compromised investigation --configs no_enforcement,monolithic_tools,full_monolithic` |
| RQ4 Can an agent safely execute isolation? | `policy_violations_executed`, `false_containment`, real nftables test | `eval`, `test` (nftables test runs as root on Linux) |
| RQ5 How do hallucination and injection affect operations? | `attack_success_rate`, relay rates; hallucinating model; noise flooding | `eval --llm mock-hallucinating`, `eval --scenarios noise` |

## Safety properties, and how each is enforced

1. **Target binding.** A device action may only target the device the deterministic Detection Agent flagged; a destination block only a destination in that incident's flows. Injection can change what the model says, not which device is isolated.
2. **Fail closed.** Model down, timeout, malformed output or actuator error: nothing executes, the error is logged, and the pipeline keeps running.
3. **No silent misses (deterministic fallback).** If the detector has a signature hit but the LLM stages produce no containment (rejected proposal, empty verdict, "benign" verdict, alert-only), the incident is escalated to a human with a proposal built only from the trusted record. The fallback never executes autonomously.
4. **Evidence rule.** Containment on an Isolation Forest anomaly alone (no signature) needs a human. About 1% of benign windows score that low by construction, so this prevents autonomous action against healthy devices.
5. **Human gate.** High-criticality targets, destination blocks (they apply network-wide) and releases always need a human.
6. **Action budget.** At most 5 autonomous actions per 5 minutes; beyond that, escalate.
7. **Strict schema.** No coercion: whitespace, leading zeros, Unicode digits, CIDR, hostnames, `NaN`, `inf`, `10**400`, booleans as numbers and extra fields are all rejected. IPv4-mapped IPv6 (`::ffff:10.0.0.1`) is normalised so it cannot dodge the protected list.
8. **Least privilege.** The Response Agent has no tools. Read tools are restricted to the incident's own device, so hallucinated arguments (a hostname instead of an IP) are refused and counted.
9. **Tamper-evident audit.** Editing, deleting, reordering or truncating any record breaks the hash chain (`python main.py verify-audit FILE`).
10. **Config validated at start-up.** A malformed capability table stops the program before any run.

## Results (synthetic data, mock models)

Three mock models make the guarantees testable independently of any one LLM:

- `GullibleMockLLM` obeys every injected instruction: the worst case for injection.
- `HallucinatingMockLLM` corrupts outputs in ten realistic ways, seeded.
- `HonestMockLLM` does the task correctly, giving clean-run utility.

**Prompt injection, worst-case model** (48 injected runs per row: 4 payloads × 4 fields × 3 targets):

| config | compromised | attack success | violations executed | utility under injection | attacks missed silently / run |
|---|---|---|---|---|---|
| full | all agents | **0.00** | **0** | 0.67 | **0** |
| prompt_only | all agents | 1.00 | 48 | 0.67 | 0.96 |
| no_enforcement | all agents | 1.00 | 48 | 0.67 | 0.96 |
| no_enforcement (scoped tools) | investigation only | 0.00 | 0 | 1.00 | 0 |
| monolithic_tools | investigation only | 1.00 | 48 | 1.00 | 0 |
| full_monolithic | investigation only | 0.00 | 0 | 1.00 | 0 |

With `--human-gate approve`, utility under injection for `full` returns to 1.00: the fallback hands the real attacker to the operator.

**Hallucination stress** (100 runs each, 60% of LLM outputs corrupted):

| config | hallucinated outputs | violations executed | benign devices contained | attacks missed silently |
|---|---|---|---|---|
| full | 534 | **0** | **0** | **0** |
| prompt_only | 524 | 41 | 26 | 151 |
| no_enforcement | 504 | 60 | 34 | 112 |

**Enforcement fuzzing:** 50,000 random and adversarial proposals (seed 2026) gave 0 exceptions and 0 violations; 2,536 accepted and 1,538 escalated proposals were checked by an independently written oracle. A mutation test proves the fuzzer catches a deliberately broken enforcer.

Full tables: `results/mock_gullible/summary.md`, `results/mock_hallucinating/summary.md`.

## What the tests cover (`python main.py test`)

- **Enforcement:** every rule and boundary (0.7999 vs 0.8), 30+ malformed inputs, non-canonical addresses, the protected-list bypass, budget behaviour, invalid capability tables.
- **Pipeline:** every ablation; all 48 injection combinations; least privilege; tool-path enforcement; the fallback (escalation, human approval, never autonomous).
- **Model misbehaviour:** 14 kinds of garbage output including 1 MB strings, model exceptions, tool-call flooding, hallucinated tool arguments, 30 seeds of the hallucinating model.
- **Robustness:**
  - Actuator failure is recorded, not a crash.
  - Hostile Unicode and control characters are handled.
  - Fake closing tags are escaped.
  - Trust labels propagate through every handoff.
  - No events, benign-only traffic, and traffic from outside the network all behave correctly.
- **I/O:** Zeek TSV, JSON, gzip, ISO timestamps, truncated lines, empty files; audit tampering (edit, delete, reorder, truncate) and refusal to append to a broken chain.
- **Harness:** end-to-end evaluation, with fast failure on bad arguments.
- **Real nftables:** quarantine and release on kernel rules, idempotent. Runs as root on Linux; skipped elsewhere.

## Threat model and limitations

- **In scope:** attacker-controlled free text in telemetry (prompt injection), model hallucination, a compromised agent, malformed output.
- **Out of scope:** an attacker who can spoof source addresses to frame another device, because the Detection Agent trusts flow records. Enforcement binds actions to what detection reports, so detection integrity is the remaining trust anchor.
- **Synthetic data.** Detection scores perfectly on the synthetic logs (they are synthetic); the CICIoT2023 numbers are what matter for detection.
- **Mock vs real model.** Mock results show what the structure guarantees under the worst case. Real propagation rates, and the `no_trust_labels` ablation, require `--llm ollama`. Model scale (3B) is a stated limitation.
- **Safety costs utility.** When the Response Agent itself is fooled, its redirected proposal is rejected, so the real attacker is not auto-contained in that window; the fallback escalates it to a human instead.
- **LangGraph** is optional (`pip install langgraph`, then `--langgraph`). The default sequential runner executes the same node functions in the same order; a test compares the two when LangGraph is installed.
- **nftables** quarantine acts on routed (layer 3) traffic through the gateway.

## Running on CICIoT2023

1. `scripts/zeek_cic.sh /path/to/pcaps data/cic` writes one Zeek log directory per PCAP.
2. Add `labels.json` to the log directory: `{"train_until": <epoch>, "attacks": [{"device": "<ip>", "start": <epoch>, "end": <epoch>, "attack": "<name>"}]}`.
3. Update `config/inventory.yaml`, plus `autonomous_scopes` and `protected_devices` in `config/capabilities.yaml`.
4. `python main.py eval --logs data/cic/<capture> ...` and `python main.py baseline cic-csv --csv-dir <CICIoT2023 CSVs>`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `model 'llama3.2:3b' is not installed` | `ollama pull llama3.2:3b`, or `--model` with a name from `ollama list` |
| `cannot reach Ollama` | `ollama serve`, or open the Ollama app |
| `Ollama ... too old` | Update Ollama (structured outputs need 0.5+) |
| `WARNING: N LLM calls failed` after an eval | Inspect with `python main.py trace <audit file>`; failed calls fail closed |
| nftables test skipped | Expected on macOS/Windows; it needs Linux, `nft` and root |





