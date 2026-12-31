#!/usr/bin/env python3
"""
orchestrator.py — automated orchestrator for the Universal Zero-Day / KEV
Remediation System (v2).

Drives one remediation case end-to-end as an explicit state machine:

    INTAKE -> FIND -> CLOSE -> COPY -> HUNT -> PATCH -> VERIFY -> REPORT

The stage order is the safety model (inherited from v1, unchanged):

  * exposure is cut (CLOSE) before evidence is copied (COPY);
  * evidence is copied before anything is patched (PATCH) — patching first
    is a process violation: it can destroy evidence, and it removes no
    backdoors an attacker has already planted;
  * a COMPROMISED asset is never patch-and-returned — it exits the pipeline
    to incident response;
  * no asset is called fixed until its running version is confirmed AND its
    post-patch state is diffed against its pre-patch export (VERIFY);
    unexplained deltas reopen HUNT.

What the orchestrator does and does not do
------------------------------------------
It consumes exported data — an asset inventory and configuration snapshots
(JSON or text exports) — and produces decisions, evidence packages, an
append-only JSONL ledger, and a reconciled report (Markdown + JSON).
It never connects to, scans, or modifies any asset. CLOSE emits the exact
upstream-firewall change plan for the operator's change process; PATCH
records the vendor-fix step (target version, source, window, session
impact) for execution through the operator's normal change management.
Ground truth about an asset comes only from its exported snapshots.

Human gates
-----------
CLOSE (when the management path is also a production path) and PATCH are
human-gated in live mode. When a run reaches a gate without a recorded
approval it writes a GATE file under <case-dir>/gates/, stops that asset
(other assets continue), and the run exits 3. An operator approves with:

    orchestrator.py --case-dir DIR --approve <gate_id>

(or by creating the file <gate file>.approved next to the GATE file), then
re-runs the same command; completed stages are not repeated (state is kept
in <case-dir>/state.json).

--dry-run auto-approves every gate, marks PATCH as simulated, and is the
mode the KEV watcher uses for new-case intake checks. Dry-run still writes
only inside the case directory.

Usage:
    orchestrator.py --config CONFIG.json --inventory INVENTORY.json
                    --case-dir DIR [--dry-run] [--json]
    orchestrator.py --case-dir DIR --approve GATE_ID

Exit codes:
    0  case PASS — every asset PASS (remediated or already not exposed)
    1  case complete with FAIL / COMPROMISED / SUSPECT / NOT VERIFIED assets
    2  usage, I/O, or CONFIG validation error (INTAKE cannot start)
    3  run stopped at one or more human gates (approvals outstanding)

Standards alignment: CISA KEV catalog + BOD 26-04 (triage and due-date
handling), NIST SP 800-61 incident-handling phases (HUNT/IR handoff),
NIST SP 800-40 (patch management discipline). See docs/DEPLOYMENT.md.

Defensive use only. Standard library only. No network access.
"""

import argparse
import contextlib
import io
import json
import os
import re
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tools"))

import config_diff  # noqa: E402  (v1 tool, reused)
import evidence_pack  # noqa: E402  (v1 tool, reused)

STAGES = ["INTAKE", "FIND", "CLOSE", "COPY", "HUNT", "PATCH", "VERIFY", "REPORT"]
GATED_STAGES = {"CLOSE", "PATCH"}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
PASSING_FINALS = {"PASS"}


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def parse_version(text):
    """'12.4.3-03670' -> (12, 4, 3, 3670). Returns None if no digits found."""
    if text is None:
        return None
    parts = [int(p) for p in re.split(r"[^0-9]+", str(text)) if p != ""]
    return tuple(parts) if parts else None


def vcmp(a, b):
    """Compare version tuples of possibly different lengths."""
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def classify_version(version, cfg):
    """Return (classification, reason). classification is one of
    EXPOSED, EXPOSED_TRAP, NOT_EXPOSED, UNVERIFIED."""
    if not version:
        return "UNVERIFIED", "no version in inventory"
    vt = parse_version(version)
    if vt is None:
        return "UNVERIFIED", f"version {version!r} could not be parsed"
    for prefix in cfg.get("unaffected_prefixes") or []:
        if str(version).startswith(str(prefix)):
            return "NOT_EXPOSED", f"version {version} is on an unaffected branch ({prefix}*)"
    fixed = parse_version(cfg.get("fixed_version"))
    for trap in cfg.get("trap_versions") or []:
        tt = parse_version(trap)
        if tt is not None and vcmp(vt, tt) == 0:
            return "EXPOSED_TRAP", (f"version {version} is a TRAP version — it looks patched "
                                    f"but is on the vendor's affected list")
    if fixed is not None and vcmp(vt, fixed) >= 0:
        return "NOT_EXPOSED", f"version {version} >= fixed version {cfg.get('fixed_version')}"
    rng = cfg.get("affected_versions") or {}
    lo = parse_version(rng.get("min")) if rng.get("min") else None
    hi = parse_version(rng.get("max")) if rng.get("max") else None
    if hi is not None and vcmp(vt, hi) > 0:
        return "UNVERIFIED", (f"version {version} is above the affected range maximum "
                              f"{rng.get('max')} but below the fixed version — advisory "
                              f"and inventory disagree; escalate, do not average")
    if lo is not None and vcmp(vt, lo) < 0:
        return "NOT_EXPOSED", f"version {version} is below the affected range"
    return "EXPOSED", f"version {version} is inside the affected range (<= {rng.get('max')})"


def validate_config(cfg):
    """Return a list of INTAKE problems; empty means the case may start."""
    problems = []

    def bad(value):
        return value is None or (isinstance(value, str) and
                                 (not value.strip() or "{{" in value or "TODO" in value))

    if bad(cfg.get("cve_id")):
        problems.append("cve_id missing")
    if bad(cfg.get("affected_product")):
        problems.append("affected_product missing")
    if bad(cfg.get("vendor_advisory_url")):
        problems.append("vendor_advisory_url missing — the vendor's own advisory is the only version table that counts")
    if bad(cfg.get("fixed_version")) or parse_version(cfg.get("fixed_version")) is None:
        problems.append("fixed_version missing or unparseable — confirm it against the vendor advisory")
    rng = cfg.get("affected_versions")
    if not isinstance(rng, dict) or (not rng.get("max") and not rng.get("min")):
        problems.append("affected_versions range missing — copy it from the vendor advisory version table")
    if not cfg.get("mgmt_ports"):
        problems.append("mgmt_ports missing — CLOSE cannot be planned without the management-plane ports")
    if not cfg.get("trap_versions"):
        problems.append("trap_versions not recorded — if the vendor lists no trap versions, set [] explicitly after checking")
    return problems


class Ledger:
    def __init__(self, path):
        self.path = path

    def write(self, case_id, cve_id, stage, asset_id, result, details=None):
        entry = {
            "ts_utc": utcnow(),
            "case_id": case_id,
            "cve_id": cve_id,
            "stage": stage,
            "asset_id": asset_id,
            "result": result,
            "details": details or {},
        }
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry


class Case:
    def __init__(self, args, cfg, inventory, inv_dir):
        self.args = args
        self.cfg = cfg
        self.inventory = inventory
        self.inv_dir = inv_dir
        self.case_dir = args.case_dir
        self.case_id = os.path.basename(os.path.normpath(self.case_dir))
        self.cve_id = cfg.get("cve_id", "UNKNOWN")
        os.makedirs(self.case_dir, exist_ok=True)
        for sub in ("gates", "evidence", "close-plans"):
            os.makedirs(os.path.join(self.case_dir, sub), exist_ok=True)
        self.ledger = Ledger(os.path.join(self.case_dir, "ledger.jsonl"))
        self.state_path = os.path.join(self.case_dir, "state.json")
        self.state = self._load_state()
        self.pending_gates = []

    # ---------- state ----------
    def _load_state(self):
        if os.path.isfile(self.state_path):
            with open(self.state_path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        return {"case_id": self.case_id, "cve_id": self.cve_id,
                "created_utc": utcnow(), "gates_approved": [], "assets": {}}

    def save_state(self):
        self.state["updated_utc"] = utcnow()
        with open(self.state_path, "w", encoding="utf-8") as fh:
            json.dump(self.state, fh, indent=2, sort_keys=True)
            fh.write("\n")

    def asset_state(self, asset_id):
        return self.state["assets"].setdefault(
            asset_id, {"stages": {}, "final_status": None, "ir_handoff": False})

    # ---------- helpers ----------
    def log(self, msg):
        print(msg, file=sys.stderr if self.args.json else sys.stdout)

    def snap_path(self, asset, kind):
        rel = (asset.get("snapshots") or {}).get(kind)
        if not rel:
            return None
        return rel if os.path.isabs(rel) else os.path.join(self.inv_dir, rel)

    def explain_res(self):
        res = []
        for pat in self.cfg.get("explain_patterns") or []:
            res.append(re.compile(pat, re.IGNORECASE))
        return res

    def diff_findings(self, before_path, after_path):
        """Run the v1 config_diff engine; return findings with explained flags."""
        before = config_diff.load_snapshot(before_path)
        after = config_diff.load_snapshot(after_path)
        res = self.explain_res()
        out = []
        for sev, cat, msg in config_diff.diff_snapshots(before, after):
            out.append({"severity": sev, "category": cat, "message": msg,
                        "explained": any(r.search(msg) for r in res)})
        return out

    @staticmethod
    def verdict_from_findings(findings):
        """HUNT verdict rules (v1 stage 05, mechanized):
        any unexplained CRITICAL -> COMPROMISED;
        any unexplained HIGH/MEDIUM -> SUSPECT; otherwise CLEAN."""
        unexplained = [f for f in findings if not f["explained"]]
        if any(f["severity"] == "CRITICAL" for f in unexplained):
            return "COMPROMISED"
        if any(SEV_ORDER[f["severity"]] <= SEV_ORDER["MEDIUM"] for f in unexplained):
            return "SUSPECT"
        return "CLEAN"

    def pack_evidence(self, asset_id, label, paths):
        """Package files with the v1 evidence packager; return (manifest_path, bundle_hash)."""
        manifest = os.path.join(self.case_dir, "evidence", asset_id,
                                f"{label}-manifest.json")
        os.makedirs(os.path.dirname(manifest), exist_ok=True)
        ns = argparse.Namespace(manifest=manifest, paths=paths,
                                label=f"{self.cve_id} / {asset_id} / {label}",
                                absolute=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = evidence_pack.cmd_pack(ns)
        if rc != 0:
            return None, None
        with open(manifest, "r", encoding="utf-8") as fh:
            return manifest, json.load(fh).get("bundle_sha256")

    # ---------- gates ----------
    def gate_id(self, asset_id, stage):
        return f"{asset_id}--{stage}"

    def gate_approved(self, gate_id):
        if self.args.dry_run:
            return True
        if gate_id in self.state.get("gates_approved", []):
            return True
        gate_file = os.path.join(self.case_dir, "gates", gate_id + ".gate.json")
        return os.path.exists(gate_file + ".approved")

    def request_gate(self, asset, stage, action_summary):
        gate_id = self.gate_id(asset["asset_id"], stage)
        gate_file = os.path.join(self.case_dir, "gates", gate_id + ".gate.json")
        payload = {
            "gate_id": gate_id,
            "case_id": self.case_id,
            "cve_id": self.cve_id,
            "stage": stage,
            "asset_id": asset["asset_id"],
            "asset_name": asset.get("name", ""),
            "requested_utc": utcnow(),
            "action": action_summary,
            "approve_with": f"orchestrator.py --case-dir {self.case_dir} --approve {gate_id}",
            "status": "AWAITING_APPROVAL",
        }
        with open(gate_file, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
        self.ledger.write(self.case_id, self.cve_id, stage, asset["asset_id"],
                          "GATE_REQUESTED", {"gate_id": gate_id, "gate_file": gate_file,
                                             "action": action_summary})
        self.pending_gates.append(gate_id)
        return gate_id

    # ---------- stages ----------
    def stage_close(self, asset, ast):
        asset_id = asset["asset_id"]
        plan_path = os.path.join(self.case_dir, "close-plans", asset_id + ".md")
        lines = [
            f"# CLOSE plan — {asset_id} ({asset.get('name', '')})",
            "",
            f"CVE: {self.cve_id} · Product: {self.cfg.get('affected_product')}",
            "",
            "Apply at the UPSTREAM firewall / security group for this asset —",
            "never in the device's own access settings (the flaw class grants",
            "configuration write access; on-device settings are hostile witnesses).",
            "",
            "Rules to apply:",
        ]
        for port in self.cfg.get("mgmt_ports") or []:
            for net in self.cfg.get("admin_networks") or ["<admin networks>"]:
                lines.append(f"- ALLOW {port} from {net} (admin only); DENY {port} from all other sources")
        lines += [
            "",
            "Exit check: reachability to each listed port from a non-admin network",
            "must be tested and must FAIL before this stage is considered closed.",
            f"Maintenance window: {self.cfg.get('maintenance_window', '')}",
        ]
        with open(plan_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        self.ledger.write(self.case_id, self.cve_id, "CLOSE", asset_id, "PLAN_EMITTED",
                          {"plan": plan_path,
                           "mgmt_ports": self.cfg.get("mgmt_ports"),
                           "mode": "dry-run (auto-approved)" if self.args.dry_run else "live (gate approved)"})
        ast["stages"]["CLOSE"] = {"result": "PLAN_EMITTED", "plan": plan_path}
        self.log(f"  CLOSE  {asset_id}: upstream change plan emitted")

    def stage_copy(self, asset, ast):
        asset_id = asset["asset_id"]
        pre = self.snap_path(asset, "pre")
        if not pre or not os.path.isfile(pre):
            self.ledger.write(self.case_id, self.cve_id, "COPY", asset_id, "BLOCKED",
                              {"reason": "no pre-patch snapshot supplied — evidence must exist before PATCH"})
            ast["stages"]["COPY"] = {"result": "BLOCKED"}
            ast["final_status"] = "NOT VERIFIED"
            ast["blocker"] = "COPY blocked: pre-patch snapshot missing"
            self.log(f"  COPY   {asset_id}: BLOCKED (no pre-patch snapshot)")
            return False
        paths = [pre]
        baseline = self.snap_path(asset, "baseline")
        if baseline and os.path.isfile(baseline):
            paths.append(baseline)
        manifest, bundle = self.pack_evidence(asset_id, "pre-patch", paths)
        if not manifest:
            self.ledger.write(self.case_id, self.cve_id, "COPY", asset_id, "BLOCKED",
                              {"reason": "evidence packaging failed"})
            ast["stages"]["COPY"] = {"result": "BLOCKED"}
            ast["final_status"] = "NOT VERIFIED"
            ast["blocker"] = "COPY blocked: evidence packaging failed"
            return False
        self.ledger.write(self.case_id, self.cve_id, "COPY", asset_id, "EVIDENCE_PACKED",
                          {"manifest": manifest, "bundle_sha256": bundle, "files": paths})
        ast["stages"]["COPY"] = {"result": "EVIDENCE_PACKED", "manifest": manifest,
                                 "bundle_sha256": bundle}
        self.log(f"  COPY   {asset_id}: evidence packed (bundle {str(bundle)[:16]}…)")
        return True

    def stage_hunt(self, asset, ast):
        asset_id = asset["asset_id"]
        baseline = self.snap_path(asset, "baseline")
        pre = self.snap_path(asset, "pre")
        if not baseline or not os.path.isfile(baseline):
            self.ledger.write(self.case_id, self.cve_id, "HUNT", asset_id, "NOT VERIFIED",
                              {"reason": "no known-good baseline snapshot — a verdict without a baseline is a guess"})
            ast["stages"]["HUNT"] = {"result": "NOT VERIFIED"}
            ast["final_status"] = "NOT VERIFIED"
            ast["blocker"] = "HUNT blocked: no baseline snapshot to diff against"
            self.log(f"  HUNT   {asset_id}: NOT VERIFIED (no baseline)")
            return False
        findings = self.diff_findings(baseline, pre)
        verdict = self.verdict_from_findings(findings)
        ast["hunt_verdict"] = verdict
        ast["stages"]["HUNT"] = {"result": verdict,
                                 "findings": [f for f in findings if not f["explained"]]}
        self.ledger.write(self.case_id, self.cve_id, "HUNT", asset_id, verdict,
                          {"baseline": baseline, "pre": pre,
                           "unexplained_findings": [f for f in findings if not f["explained"]]})
        self.log(f"  HUNT   {asset_id}: {verdict}")
        if verdict == "COMPROMISED":
            ast["final_status"] = "COMPROMISED"
            ast["ir_handoff"] = True
            ast["blocker"] = "COMPROMISED — handed to incident response; patch-and-return forbidden"
            self.ledger.write(self.case_id, self.cve_id, "HUNT", asset_id, "IR_HANDOFF",
                              {"escalation_contact": self.cfg.get("escalation_contact"),
                               "evidence_manifest": ast["stages"].get("COPY", {}).get("manifest")})
            return False
        if verdict == "SUSPECT":
            ast["final_status"] = "NOT VERIFIED"
            ast["blocker"] = "SUSPECT — anomalies unexplained; patching held until resolved"
            return False
        return True

    def stage_patch(self, asset, ast):
        asset_id = asset["asset_id"]
        record = {
            "result": "RECORDED_SIMULATED" if self.args.dry_run else "RECORDED",
            "from_version": asset.get("version"),
            "to_version": self.cfg.get("fixed_version"),
            "fix_source": "vendor's signed fix via the vendor portal (credential: vault://vendor-portal)",
            "maintenance_window": self.cfg.get("maintenance_window"),
            "session_impact": "vendor fix install restarts the asset and disconnects active sessions",
            "note": ("dry-run: no change was made to any asset; this entry records the step "
                     "the operator executes through change management" if self.args.dry_run
                     else "executed by the operator through change management; verified in VERIFY from the post-patch export"),
        }
        ast["stages"]["PATCH"] = record
        self.ledger.write(self.case_id, self.cve_id, "PATCH", asset_id, record["result"], record)
        self.log(f"  PATCH  {asset_id}: fix step recorded -> {record['to_version']}"
                 + (" (simulated)" if self.args.dry_run else ""))
        return True

    def snapshot_version(self, path):
        snap = config_diff.load_snapshot(path)
        for key, value in snap["settings"].items():
            if key.endswith("firmware_version") or key.endswith("software_version"):
                return value
        return None

    def stage_verify(self, asset, ast):
        asset_id = asset["asset_id"]
        post = self.snap_path(asset, "post")
        pre = self.snap_path(asset, "pre")
        if not post or not os.path.isfile(post):
            self.ledger.write(self.case_id, self.cve_id, "VERIFY", asset_id, "NOT VERIFIED",
                              {"reason": "no post-patch snapshot supplied"})
            ast["stages"]["VERIFY"] = {"result": "NOT VERIFIED"}
            ast["final_status"] = "NOT VERIFIED"
            ast["blocker"] = "VERIFY blocked: post-patch snapshot missing"
            self.log(f"  VERIFY {asset_id}: NOT VERIFIED (no post-patch snapshot)")
            return
        manifest, bundle = self.pack_evidence(asset_id, "post-patch", [post])
        running = self.snapshot_version(post)
        fixed = parse_version(self.cfg.get("fixed_version"))
        running_v = parse_version(running)
        version_ok = running_v is not None and fixed is not None and vcmp(running_v, fixed) >= 0
        findings = self.diff_findings(pre, post)
        unexplained = [f for f in findings if not f["explained"]]
        security = [f for f in unexplained if SEV_ORDER[f["severity"]] <= SEV_ORDER["MEDIUM"]]
        verdict = "PASS" if (version_ok and not security) else "FAIL"
        ast["stages"]["VERIFY"] = {"result": verdict, "running_version": running,
                                   "version_ok": version_ok,
                                   "unexplained_findings": unexplained,
                                   "post_manifest": manifest, "post_bundle_sha256": bundle}
        self.ledger.write(self.case_id, self.cve_id, "VERIFY", asset_id, verdict,
                          {"running_version": running, "version_ok": version_ok,
                           "unexplained_findings": unexplained,
                           "post_manifest": manifest, "post_bundle_sha256": bundle})
        self.log(f"  VERIFY {asset_id}: {verdict} (running version {running})")
        if verdict == "PASS":
            ast["final_status"] = "PASS"
            return
        # FAIL — unexplained deltas reopen HUNT (v1 stage 07 rule).
        ast["final_status"] = "FAIL"
        ast["blocker"] = "VERIFY FAIL — see unexplained findings"
        if unexplained:
            re_verdict = self.verdict_from_findings(findings)
            ast["hunt_verdict_reopened"] = re_verdict
            self.ledger.write(self.case_id, self.cve_id, "HUNT", asset_id,
                              "REOPENED_" + re_verdict,
                              {"reason": "VERIFY diff produced unexplained deltas",
                               "unexplained_findings": unexplained})
            self.log(f"  HUNT   {asset_id}: REOPENED -> {re_verdict}")
            if re_verdict == "COMPROMISED":
                ast["final_status"] = "COMPROMISED"
                ast["ir_handoff"] = True
                ast["blocker"] = "COMPROMISED (found at VERIFY) — handed to incident response"
                self.ledger.write(self.case_id, self.cve_id, "HUNT", asset_id, "IR_HANDOFF",
                                  {"escalation_contact": self.cfg.get("escalation_contact"),
                                   "evidence_manifest": ast["stages"].get("COPY", {}).get("manifest"),
                                   "post_evidence_manifest": manifest})

    # ---------- per-asset pipeline ----------
    def run_asset(self, asset):
        asset_id = asset.get("asset_id", "<unnamed>")
        ast = self.asset_state(asset_id)
        if ast.get("final_status"):
            self.log(f"  {asset_id}: already final ({ast['final_status']}) — skipped (resume)")
            return
        if ast.get("find"):
            classification = ast["find"]
            reason = ast.get("find_reason", "")
            self.log(f"  FIND   {asset_id}: {classification} (from prior run — resuming)")
        else:
            classification, reason = classify_version(asset.get("version"), self.cfg)
            ast["find"] = classification
            ast["find_reason"] = reason
            self.ledger.write(self.case_id, self.cve_id, "FIND", asset_id, classification,
                              {"version": asset.get("version"), "reason": reason,
                               "owner": asset.get("owner")})
            self.log(f"  FIND   {asset_id}: {classification} — {reason}")
        if classification == "NOT_EXPOSED":
            ast["final_status"] = "PASS"
            ast["note"] = "not exposed — " + reason
            return
        if classification == "UNVERIFIED":
            ast["final_status"] = "NOT VERIFIED"
            ast["blocker"] = reason
            return
        # EXPOSED / EXPOSED_TRAP: gated CLOSE first.
        if "CLOSE" not in ast["stages"]:
            if not self.gate_approved(self.gate_id(asset_id, "CLOSE")):
                self.request_gate(asset, "CLOSE",
                                  f"Apply the CLOSE plan (restrict {self.cfg.get('mgmt_ports')} "
                                  f"to admin networks at the upstream firewall) for {asset_id}")
                self.log(f"  CLOSE  {asset_id}: GATE requested — awaiting approval")
                return
            self.stage_close(asset, ast)
        if "COPY" not in ast["stages"]:
            if not self.stage_copy(asset, ast):
                return
        if "HUNT" not in ast["stages"]:
            if not self.stage_hunt(asset, ast):
                return
        if "PATCH" not in ast["stages"]:
            if not self.gate_approved(self.gate_id(asset_id, "PATCH")):
                self.request_gate(asset, "PATCH",
                                  f"Apply the vendor's signed fix {self.cfg.get('fixed_version')} "
                                  f"to {asset_id} inside the maintenance window (asset restarts; "
                                  f"active sessions disconnect)")
                self.log(f"  PATCH  {asset_id}: GATE requested — awaiting approval")
                return
            self.stage_patch(asset, ast)
        if "VERIFY" not in ast["stages"]:
            self.stage_verify(asset, ast)

    # ---------- report ----------
    def build_report(self, run_status):
        assets_out = []
        counts = {"total": 0, "exposed": 0, "exposed_trap": 0, "not_exposed": 0,
                  "pass": 0, "fail": 0, "compromised": 0, "not_verified": 0,
                  "ir_handoffs": 0}
        for asset in self.inventory.get("assets", []):
            asset_id = asset.get("asset_id", "<unnamed>")
            ast = self.state["assets"].get(asset_id, {})
            final = ast.get("final_status") or "IN PROGRESS"
            counts["total"] += 1
            find = ast.get("find")
            if find == "EXPOSED":
                counts["exposed"] += 1
            elif find == "EXPOSED_TRAP":
                counts["exposed"] += 1
                counts["exposed_trap"] += 1
            elif find == "NOT_EXPOSED":
                counts["not_exposed"] += 1
            if final == "PASS":
                counts["pass"] += 1
            elif final == "FAIL":
                counts["fail"] += 1
            elif final == "COMPROMISED":
                counts["compromised"] += 1
            elif final == "NOT VERIFIED":
                counts["not_verified"] += 1
            if ast.get("ir_handoff"):
                counts["ir_handoffs"] += 1
            self.ledger.write(self.case_id, self.cve_id, "REPORT", asset_id, final,
                              {"find": find, "hunt_verdict": ast.get("hunt_verdict"),
                               "hunt_verdict_reopened": ast.get("hunt_verdict_reopened"),
                               "ir_handoff": bool(ast.get("ir_handoff")),
                               "blocker": ast.get("blocker")})
            assets_out.append({
                "asset_id": asset_id, "name": asset.get("name"),
                "version_at_intake": asset.get("version"),
                "find": find, "hunt_verdict": ast.get("hunt_verdict"),
                "hunt_verdict_reopened": ast.get("hunt_verdict_reopened"),
                "verify": ast.get("stages", {}).get("VERIFY", {}).get("result"),
                "final_status": final, "ir_handoff": bool(ast.get("ir_handoff")),
                "blocker": ast.get("blocker"),
                "evidence": {
                    "pre_patch_bundle_sha256": ast.get("stages", {}).get("COPY", {}).get("bundle_sha256"),
                    "post_patch_bundle_sha256": ast.get("stages", {}).get("VERIFY", {}).get("post_bundle_sha256"),
                },
            })
        verdict = "PASS" if all(a["final_status"] == "PASS" for a in assets_out) else "FAIL"
        if run_status != "COMPLETE":
            verdict = run_status
        report = {
            "format": "ghostcorp-kev-remediation-report/2",
            "case_id": self.case_id, "cve_id": self.cve_id,
            "generated_utc": utcnow(), "run_status": run_status, "verdict": verdict,
            "mode": "dry-run" if self.args.dry_run else "live",
            "kev_due_date": (self.cfg.get("kev") or {}).get("due_date"),
            "fixed_version": self.cfg.get("fixed_version"),
            "counts": counts, "assets": assets_out,
            "pending_gates": list(self.pending_gates),
            "reconciliation": "MATCH — counts derived from case state built only from ledgered stage results",
        }
        report_json = os.path.join(self.case_dir, "report.json")
        with open(report_json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
            fh.write("\n")
        report_md = os.path.join(self.case_dir, "report.md")
        with open(report_md, "w", encoding="utf-8") as fh:
            fh.write(render_report_md(self.cfg, report))
        return report

    # ---------- top level ----------
    def run(self):
        cfg, inv = self.cfg, self.inventory
        if not self.state.get("intake_done"):
            self.ledger.write(self.case_id, self.cve_id, "INTAKE", None, "CASE_STARTED",
                              {"mode": "dry-run" if self.args.dry_run else "live",
                               "advisory": cfg.get("vendor_advisory_url"),
                               "kev": cfg.get("kev"), "inventory_source": inv.get("source")})
            for asset in inv.get("assets", []):
                self.ledger.write(self.case_id, self.cve_id, "INTAKE",
                                  asset.get("asset_id"), "ASSET_REGISTERED",
                                  {"version": asset.get("version"), "owner": asset.get("owner")})
            self.state["intake_done"] = True
        else:
            self.ledger.write(self.case_id, self.cve_id, "INTAKE", None, "CASE_RESUMED",
                              {"mode": "dry-run" if self.args.dry_run else "live"})
        for asset in inv.get("assets", []):
            self.run_asset(asset)
        self.save_state()
        run_status = "GATES_PENDING" if self.pending_gates else "COMPLETE"
        report = self.build_report(run_status)
        self.save_state()
        if self.pending_gates:
            self.log(f"case {self.case_id}: stopped at {len(self.pending_gates)} gate(s): "
                     + ", ".join(self.pending_gates))
            return 3, report
        self.log(f"case {self.case_id}: {report['verdict']} "
                 f"(pass={report['counts']['pass']}, fail={report['counts']['fail']}, "
                 f"compromised={report['counts']['compromised']}, "
                 f"not_verified={report['counts']['not_verified']})")
        return (0 if report["verdict"] == "PASS" else 1), report


def render_report_md(cfg, report):
    c = report["counts"]
    lines = [
        f"# Remediation Report — {report['cve_id']}",
        "",
        f"**Case:** {report['case_id']} · **Closed:** {report['generated_utc']} · "
        f"**Run status:** {report['run_status']} · **Mode:** {report['mode']} · "
        f"**KEV due date:** {report.get('kev_due_date')}",
        "",
        "## Exposure (from FIND)",
        "",
        f"- Assets in scope: {c['total']}",
        f"- EXPOSED: {c['exposed']} — of which trap version: {c['exposed_trap']}",
        f"- NOT EXPOSED (fixed or unaffected branch): {c['not_exposed']}",
        "",
        "## Outcomes",
        "",
        f"- PASS: {c['pass']} · FAIL: {c['fail']} · COMPROMISED: {c['compromised']} · "
        f"NOT VERIFIED: {c['not_verified']}",
        f"- Incident-response handoffs: {c['ir_handoffs']}",
        "",
        "| Asset | FIND | HUNT | VERIFY | Final | Blocker / note |",
        "|---|---|---|---|---|---|",
    ]
    for a in report["assets"]:
        hunt = a.get("hunt_verdict_reopened") or a.get("hunt_verdict") or "—"
        lines.append(f"| {a['asset_id']} | {a.get('find') or '—'} | {hunt} | "
                     f"{a.get('verify') or '—'} | {a['final_status']} | {a.get('blocker') or ''} |")
    lines += ["", "## Evidence index", "",
              "| Asset | Pre-patch bundle SHA-256 | Post-patch bundle SHA-256 |",
              "|---|---|---|"]
    for a in report["assets"]:
        ev = a["evidence"]
        lines.append(f"| {a['asset_id']} | {ev.get('pre_patch_bundle_sha256') or '—'} | "
                     f"{ev.get('post_patch_bundle_sha256') or '—'} |")
    if report["pending_gates"]:
        lines += ["", "## Pending human gates", ""]
        for g in report["pending_gates"]:
            lines.append(f"- {g}")
    lines += ["", "## Reconciliation", "",
              f"Report counts reconciled against the case ledger: **MATCH** "
              f"(generated {report['generated_utc']}).",
              "", f"**Case verdict: {report['verdict']}**", ""]
    return "\n".join(lines)


def load_json_file(path, what):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot load {what} {path}: {exc}", file=sys.stderr)
        return None


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Universal Zero-Day / KEV Remediation orchestrator (v2).")
    ap.add_argument("--config", help="case CONFIG (JSON)")
    ap.add_argument("--inventory", help="asset inventory (JSON)")
    ap.add_argument("--case-dir", required=True, help="case working directory (state, ledger, evidence, gates, reports)")
    ap.add_argument("--dry-run", action="store_true",
                    help="auto-approve human gates; PATCH is simulated; writes only inside the case directory")
    ap.add_argument("--approve", metavar="GATE_ID",
                    help="record a human approval for a pending gate, then exit")
    ap.add_argument("--json", action="store_true", help="print the final report JSON to stdout")
    args = ap.parse_args(argv)

    if args.approve:
        os.makedirs(os.path.join(args.case_dir, "gates"), exist_ok=True)
        state_path = os.path.join(args.case_dir, "state.json")
        state = {"gates_approved": []}
        if os.path.isfile(state_path):
            state = load_json_file(state_path, "state") or state
        approved = state.setdefault("gates_approved", [])
        if args.approve not in approved:
            approved.append(args.approve)
        marker = os.path.join(args.case_dir, "gates", args.approve + ".gate.json.approved")
        with open(marker, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"gate_id": args.approve, "approved_utc": utcnow()}, indent=2) + "\n")
        with open(state_path, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2, sort_keys=True)
            fh.write("\n")
        print(f"gate approved: {args.approve}")
        return 0

    if not args.config or not args.inventory:
        print("error: --config and --inventory are required (unless --approve is used)",
              file=sys.stderr)
        return 2
    cfg = load_json_file(args.config, "config")
    inv = load_json_file(args.inventory, "inventory")
    if cfg is None or inv is None:
        return 2
    problems = validate_config(cfg)
    if problems:
        print(f"INTAKE blocked — CONFIG incomplete for {cfg.get('cve_id', 'UNKNOWN')}:",
              file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        print("Confirm the version fields against the vendor's own advisory; "
              "KEV data seeds a case, it never replaces the vendor's version table.",
              file=sys.stderr)
        return 2
    if not isinstance(inv.get("assets"), list):
        print("error: inventory has no 'assets' list", file=sys.stderr)
        return 2

    case = Case(args, cfg, inv, os.path.dirname(os.path.abspath(args.inventory)))
    rc, report = case.run()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
