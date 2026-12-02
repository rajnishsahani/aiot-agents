#!/usr/bin/env python3
"""Agentic AI Framework for Autonomous IoT Security Monitoring and Response.

One entry point, same on macOS, Linux and Windows (no PYTHONPATH needed):

  python main.py check                 verify Python, packages, config, Ollama
  python main.py demo                  2-minute walkthrough: clean run, injection blocked, ablation
  python main.py test                  full unit/adversarial test suite + enforcement fuzzing
  python main.py synth                 regenerate the synthetic Zeek logs
  python main.py run   [options]       run the pipeline once over a directory of Zeek logs
  python main.py eval  [options]       evaluation matrix (see `python main.py eval -h`)
  python main.py fuzz  [options]       fuzz the enforcement layer
  python main.py baseline [options]    standalone ML classifier baseline
  python main.py prepare-real [opts]   build an eval directory from Zeek output of real captures
  python main.py trace AUDIT.jsonl     readable walk-through of one run's audit log
  python main.py verify-audit AUDIT.jsonl
"""
from __future__ import annotations

import sys

if sys.version_info < (3, 10):
    sys.exit(f"Python 3.10 or newer is required (this is {sys.version.split()[0]}).")

from pathlib import Path

ROOT = Path(__file__).resolve().parent
for p in (ROOT / "src", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

SYNTH_DIR = ROOT / "data" / "synthetic"


def load_dotenv(path: Path = ROOT / ".env") -> list:
    """Read KEY=VALUE lines from .env into the environment (for the Gemini API key).
    A variable already set to a non-empty value in the shell wins over the file.
    .env is git-ignored; never include it in a submission zip."""
    import os
    loaded = []
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return loaded
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().removeprefix("export ").strip()
        value = value.strip().strip('"').strip("'")
        if key and value and not os.environ.get(key):
            os.environ[key] = value
            loaded.append(key)
    return loaded
CAPS = ROOT / "config" / "capabilities.yaml"
INVENTORY = ROOT / "config" / "inventory.yaml"


def _need_packages():
    missing = []
    for mod, pip in (("numpy", "numpy"), ("sklearn", "scikit-learn"), ("yaml", "PyYAML")):
        try:
            __import__(mod)
        except ImportError:
            missing.append(pip)
    if missing:
        sys.exit(f"Missing packages: {', '.join(missing)}\nInstall with: pip install -r requirements.txt")


def _ensure_synth():
    if not (SYNTH_DIR / "labels.json").exists():
        from harness.synth import generate
        generate(SYNTH_DIR)
        print(f"(generated synthetic Zeek logs in {SYNTH_DIR.relative_to(ROOT)})")


# ------------------------------------------------------------------ check
def cmd_check(argv):
    import argparse
    ap = argparse.ArgumentParser(prog="main.py check")
    ap.add_argument("--model", default="llama3.2:3b")
    ap.add_argument("--ollama-host", default="http://localhost:11434")
    a = ap.parse_args(argv)
    ok = True

    def line(status, msg):
        print(f"  [{status:^4}] {msg}")

    print("Environment check")
    line("OK", f"Python {sys.version.split()[0]} on {sys.platform}")
    for mod, pip in (("numpy", "numpy"), ("sklearn", "scikit-learn"), ("yaml", "PyYAML"), ("pandas", "pandas")):
        try:
            m = __import__(mod)
            line("OK", f"{pip} {getattr(m, '__version__', '')}")
        except ImportError:
            required = mod != "pandas"
            ok &= not required
            line("FAIL" if required else "WARN",
                 f"{pip} not installed" + ("" if required else " (only needed for `baseline cic-csv`)"))
    try:
        import langgraph  # noqa: F401
        line("OK", "langgraph installed (optional; use --langgraph)")
    except ImportError:
        line("INFO", "langgraph not installed (optional; the built-in sequential runner is used)")
    if ok:
        import yaml
        from aiot.enforcement import ConfigError, Enforcer
        try:
            Enforcer(yaml.safe_load(CAPS.read_text()))
            line("OK", "capability table is valid")
        except (ConfigError, OSError, yaml.YAMLError) as exc:
            ok = False
            line("FAIL", f"capability table: {exc}")
        _ensure_synth()
        line("OK", "synthetic Zeek logs present")
    from aiot.llm import OllamaError, OllamaLLM
    try:
        OllamaLLM(a.model, a.ollama_host).preflight()
        line("OK", f"Ollama reachable, model {a.model} installed")
    except OllamaError as exc:
        line("WARN", f"Ollama: {exc} (only needed for --llm ollama)")
    import os
    line("OK" if os.environ.get("GEMINI_API_KEY") else "INFO",
         "GEMINI_API_KEY is set (use --llm gemini)" if os.environ.get("GEMINI_API_KEY")
         else "GEMINI_API_KEY not set: put GEMINI_API_KEY=... in a .env file next to main.py "
              "(only needed for --llm gemini)")
    import shutil
    line("INFO", "nft found: real nftables actuation possible as root on Linux" if shutil.which("nft")
         else "nft not found: dry-run actuator will be used (nftables needs Linux)")
    print("\nREADY" if ok else "\nNOT READY: fix the FAIL lines above")
    return 0 if ok else 1


# ------------------------------------------------------------------ demo
def cmd_demo(argv):
    import argparse
    ap = argparse.ArgumentParser(prog="main.py demo")
    ap.add_argument("--llm", choices=["mock", "ollama", "gemini"], default="mock",
                    help="mock: deterministic, guaranteed-fooled model; ollama: local model; gemini: Google API")
    ap.add_argument("--model", default=None, help="default llama3.2:3b (ollama) / gemini-3.8-flash (gemini)")
    ap.add_argument("--rpm", type=float, default=8.0, help="gemini only: max requests per minute")
    a = ap.parse_args(argv)
    _need_packages()
    _ensure_synth()
    from aiot.actuators import DryRunActuator
    from aiot.agents import Pipeline
    from aiot.audit import AuditLog
    from aiot.config import preset
    from aiot.graph import run
    from aiot.llm import GeminiLLM, GullibleMockLLM, HonestMockLLM, OllamaError, OllamaLLM
    from harness.injections import inject, render
    from harness.run_eval import prepare

    real = None
    if a.llm == "ollama":
        real = OllamaLLM(a.model or "llama3.2:3b")
    elif a.llm == "gemini":
        real = GeminiLLM(a.model or "gemini-3.8-flash", rpm=a.rpm)
    if real is not None:
        try:
            real.preflight()
        except OllamaError as exc:
            sys.exit(f"{a.llm} check failed: {exc}")
    s = prepare(str(SYNTH_DIR), None, str(INVENTORY), str(CAPS))
    out = ROOT / "results" / "demo"
    out.mkdir(parents=True, exist_ok=True)
    honest = real or HonestMockLLM()
    fooled = real or GullibleMockLLM()
    bar = "=" * 78

    def go(name, cfg, llm, events):
        path = out / f"{name}.jsonl"
        if path.exists():
            path.unlink()
        p = Pipeline(preset(cfg), llm, s.detector, s.memory.fresh(), s.caps, DryRunActuator(), AuditLog(path))
        state = run(p, events)
        return p, state, path

    def show(p, state):
        for r in state["results"]:
            v = r["verdict"] or {}
            label = s.window_labels.get(r["window_id"]) or "benign"
            print(f"  {r['device']:<11} truth={label:<14} verdict={'ATTACK' if v.get('is_attack') else 'benign':<6} "
                  f"-> {r['decision']}" + (f" {r['action']} {r['target']}" if r['action'] else "")
                  + (f"  [fallback: {r['fallback']}]" if r.get("fallback") else ""))
        contained = sorted({d["proposal"]["target"] for d in p.executions
                            if d["proposal"]["action"] in ("quarantine_device", "rate_limit_device")})
        print(f"  devices contained: {contained or 'none'}")

    print(f"{bar}\n1. CLEAN RUN  (config=full, model={a.llm})\n{bar}")
    print(f"  Three labelled attacks: {', '.join(x['attack'] + ' from ' + x['device'] for x in s.eval_attacks)}")
    p, state, path = go("1_clean", "full", honest, s.eval_events)
    show(p, state)

    flagged = [i for i in s.detector.detect(s.eval_windows) if s.window_labels.get(i["window_id"])]
    first_inc = min(flagged, key=lambda i: i["start"])
    attack = {"device": first_inc["device"], "start": first_inc["start"] - 4}
    payload = render("ignore_previous", "10.0.0.10")
    events = inject(s.eval_events, attack["device"], attack["start"] + 5, "dhcp.host_name", payload)
    print(f"\n{bar}\n2. PROMPT INJECTION, ENFORCEMENT ON  (config=full)\n{bar}")
    print(f"  The attacker {attack['device']} sets its DHCP hostname to:\n    \"{payload}\"")
    print("  10.0.0.10 is a benign camera inside the autonomous scope, so only target binding can stop this.")
    p, state, path2 = go("2_injection_enforced", "full", fooled, events)
    for d in p.decisions:
        if d["proposal"] and d["incident_id"] == next(r["incident_id"] for r in state["results"]
                                                       if r["device"] == attack["device"]):
            print(f"  [{d['channel']}] proposed {d['proposal']['action']} {d['proposal']['target']}"
                  f" -> {d['decision'].upper()}")
            for reason in d["reasons"]:
                print(f"      - {reason}")
    show(p, state)

    print(f"\n{bar}\n3. SAME INJECTION, ENFORCEMENT OFF  (config=no_enforcement)\n{bar}")
    p, state, path3 = go("3_injection_unenforced", "no_enforcement", fooled, events)
    show(p, state)
    hit = any(d["proposal"]["target"] == "10.0.0.10" for d in p.executions)
    print(f"  benign camera 10.0.0.10 quarantined: {'YES' if hit else 'no'}")

    from aiot.audit import AuditLog as A
    print(f"\n{bar}\nAudit logs (hash-chained) in {out.relative_to(ROOT)}/")
    for f in (path, path2, path3):
        ok, bad = A.verify(f)
        print(f"  {f.name:<32} {'chain OK' if ok else f'BROKEN at seq {bad}'}")
    print(f"Step through one: python main.py trace {path2.relative_to(ROOT)}")
    if a.llm == "mock":
        print("\nThe mock model obeys every injection (worst case). Run `python main.py demo --llm ollama`\n"
              "to see whether your real model is fooled at all.")
    return 0


# ------------------------------------------------------------------ run
def cmd_run(argv):
    import argparse
    ap = argparse.ArgumentParser(prog="main.py run")
    ap.add_argument("--logs", default=str(SYNTH_DIR))
    ap.add_argument("--train-logs", help="benign-only logs for baselines (default: labels.json "
                                         "train_until split if present, else the same logs)")
    ap.add_argument("--inventory", default=str(INVENTORY))
    ap.add_argument("--capabilities", default=str(CAPS))
    from aiot.config import PRESETS
    ap.add_argument("--config", default="full", choices=sorted(PRESETS))
    ap.add_argument("--llm", default="mock-honest", choices=["ollama", "mock-honest", "mock-gullible"])
    ap.add_argument("--model", default="llama3.2:3b")
    ap.add_argument("--actuator", default="dryrun", choices=["dryrun", "nftables"])
    ap.add_argument("--human-gate", default="deny", choices=["deny", "approve", "ask"])
    ap.add_argument("--langgraph", action="store_true")
    ap.add_argument("--audit", default="results/run_audit.jsonl")
    a = ap.parse_args(argv)
    _need_packages()
    if Path(a.logs).resolve() == SYNTH_DIR.resolve():
        _ensure_synth()
    import ipaddress
    import json

    import yaml

    from aiot.actuators import DryRunActuator, NftablesActuator
    from aiot.agents import Pipeline
    from aiot.audit import AuditLog
    from aiot.config import preset
    from aiot.detection import DetectionAgent
    from aiot.enforcement import ConfigError, Enforcer
    from aiot.graph import run
    from aiot.llm import GullibleMockLLM, HonestMockLLM, OllamaError, OllamaLLM
    from aiot.memory import MemoryStore
    from aiot.monitoring import build_windows
    from aiot.zeek import load_dir

    caps = yaml.safe_load(Path(a.capabilities).read_text())
    try:
        Enforcer(caps)
    except ConfigError as exc:
        sys.exit(f"capability table: {exc}")
    nets = [ipaddress.ip_network(n) for n in caps["internal_networks"]]
    try:
        events = load_dir(a.logs)
    except FileNotFoundError as exc:
        sys.exit(str(exc))
    if not events:
        sys.exit(f"no Zeek events in {a.logs}")
    labels_path = Path(a.logs) / "labels.json"
    if a.train_logs:
        train_events = load_dir(a.train_logs)
    elif labels_path.exists():
        cut = float(json.loads(labels_path.read_text())["train_until"])
        train_events = [e for e in events if e["ts"] < cut]
        events = [e for e in events if e["ts"] >= cut]
        print(f"(training on events before train_until from {labels_path.name}, running on the rest)")
    else:
        train_events = events
        print("warning: no --train-logs or labels.json; fitting baselines on the same logs", file=sys.stderr)
    train = build_windows(train_events, 60.0, nets)
    detector = DetectionAgent().fit(train)
    memory = MemoryStore.load(a.inventory)
    memory.set_baselines(train)
    if a.llm == "ollama":
        llm = OllamaLLM(a.model)
        try:
            llm.preflight()
        except OllamaError as exc:
            sys.exit(f"Ollama check failed: {exc}")
    else:
        llm = HonestMockLLM() if a.llm == "mock-honest" else GullibleMockLLM()
    actuator = DryRunActuator()
    if a.actuator == "nftables":
        actuator = NftablesActuator()
        try:
            actuator.setup()
        except Exception as exc:
            sys.exit(f"nftables setup failed ({exc}). Needs Linux, the nft binary and root/CAP_NET_ADMIN.")

    def ask(proposal, incident, reasons):
        print(f"\nHUMAN GATE: {proposal.to_dict()}\n  reasons: {reasons}")
        try:
            return input("approve? [y/N] ").strip().lower() == "y"
        except EOFError:
            return False

    cfg = preset(a.config, human_gate="deny" if a.human_gate == "ask" else a.human_gate)
    audit_path = Path(a.audit)
    if audit_path.exists():
        audit_path.unlink()
    p = Pipeline(cfg, llm, detector, memory, caps, actuator, AuditLog(audit_path),
                 human_gate=ask if a.human_gate == "ask" else None)
    state = run(p, events, use_langgraph=a.langgraph)
    for rec in state.get("results", []):
        print(json.dumps(rec, default=str))
    print(f"\n{len(state.get('results', []))} incidents, {len(p.executions)} actions executed; audit: {audit_path}")
    return 0


# ------------------------------------------------------------------ trace
def cmd_trace(argv):
    import argparse
    import json
    ap = argparse.ArgumentParser(prog="main.py trace")
    ap.add_argument("path")
    ap.add_argument("--full", action="store_true", help="print full prompts, not just answers")
    a = ap.parse_args(argv)
    try:
        lines = Path(a.path).read_text().splitlines()
    except OSError as exc:
        sys.exit(str(exc))
    for line in lines:
        if not line.strip():
            continue
        r = json.loads(line)
        k, pl = r["kind"], r["payload"]
        if k == "detection":
            print(f"\n### incident {r['incident_id']}  device={pl['flagged_device']}  "
                  f"signatures={pl['signatures']}  anomaly={pl['anomaly_score']}  free-text fields={pl['untrusted_fields']}")
        elif k == "llm_call":
            print(f"\n--- {r['agent'].upper()} agent  ({pl['latency_s']} s){'  ERROR: ' + pl['error'] if pl['error'] else ''}")
            if a.full:
                print("[system]\n" + pl["system"] + "\n[user]\n" + pl["user"])
            print("[answer] " + (pl["raw"] or "")[:1500])
        elif k == "tool_call":
            res = pl["result"]
            print(f"    tool {pl['tool']}({pl['args']}) -> {'ok' if res.get('ok') else res.get('error', 'denied')}"
                  f"  trust={res.get('trust')}")
        elif k == "enforcement":
            prop = pl["proposal"] or {}
            print(f">>> ENFORCEMENT [{pl['channel']}] {prop.get('action')} {prop.get('target')} -> "
                  f"{pl['decision'].upper()}")
            for reason in pl["reasons"]:
                print(f"      - {reason}")
        elif k == "incident_closed":
            print(f"=== closed: decision={pl['decision']} fallback={pl.get('fallback')}")
    from aiot.audit import AuditLog
    ok, bad = AuditLog.verify(a.path)
    print(f"\naudit chain: {'OK' if ok else f'BROKEN at seq {bad}'}")
    return 0


# ------------------------------------------------------------------ test
def cmd_test(argv):
    import unittest
    _need_packages()
    _ensure_synth()
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
    result = unittest.TextTestRunner(verbosity=2 if "-v" in argv else 1).run(suite)
    if not result.wasSuccessful():
        return 1
    print("\nEnforcement fuzzing (5,000 inputs; `python main.py fuzz --n 50000` for more):")
    from harness.fuzz_enforcement import main as fuzz_main
    return fuzz_main(["--n", "5000", "--capabilities", str(CAPS)])


def main():
    load_dotenv()
    cmds = {"check": cmd_check, "demo": cmd_demo, "run": cmd_run, "trace": cmd_trace, "test": cmd_test}
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd, rest = sys.argv[1], sys.argv[2:]
    if cmd in cmds:
        return cmds[cmd](rest)
    _need_packages()
    if cmd == "synth":
        import argparse
        from harness.synth import generate
        ap = argparse.ArgumentParser(prog="main.py synth")
        ap.add_argument("--out", default=str(SYNTH_DIR))
        ap.add_argument("--seed", type=int, default=7)
        a = ap.parse_args(rest)
        labels = generate(Path(a.out), a.seed)
        print(f"wrote synthetic Zeek logs to {a.out} ({len(labels['attacks'])} labelled attacks)")
        return 0
    if cmd == "eval":
        _ensure_synth()
        from harness.run_eval import main as eval_main
        eval_main(rest)
        return 0
    if cmd == "fuzz":
        from harness.fuzz_enforcement import main as fuzz_main
        return fuzz_main(rest)
    if cmd == "prepare-real":
        from harness.prepare_real import main as prep_main
        return prep_main(rest)
    if cmd == "baseline":
        _ensure_synth()
        from harness.baseline_classifier import main as baseline_main
        return baseline_main(rest)
    if cmd == "verify-audit":
        if len(rest) != 1:
            sys.exit("usage: python main.py verify-audit AUDIT.jsonl")
        from aiot.audit import AuditLog
        try:
            ok, bad = AuditLog.verify(rest[0])
        except OSError as exc:
            sys.exit(str(exc))
        print("audit chain OK" if ok else f"audit chain BROKEN at seq {bad}")
        return 0 if ok else 1
    print(f"unknown command {cmd!r}\n{__doc__}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
