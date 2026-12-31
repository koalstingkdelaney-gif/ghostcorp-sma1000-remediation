#!/usr/bin/env python3
"""
config_diff.py — diff two exported configuration snapshots and flag
security-relevant deltas.

Built for the VERIFY stage of the Universal Zero-Day / KEV Remediation
system: a patch is not "verified clean" until accounts, keys, tokens, and
settings on the asset are diffed against the pre-patch export captured in
the COPY stage. This tool is vendor-agnostic — it knows nothing about any
specific appliance. It consumes generic snapshots:

  * JSON snapshots: an object that may contain any of
        "accounts" / "users" / "admins"      -> list of {username|name, role|privileges, ...}
        "ssh_keys" / "authorized_keys"       -> list of strings or {owner, key}
        "api_tokens" / "tokens"              -> list of {id|name, value|value_hash, ...}
        anything else scalar                 -> treated as settings (flattened, dot paths)
  * Text snapshots: line-based exports. Lines that look like SSH public
    keys are treated as keys; "key = value" / "key: value" lines are
    treated as settings; all other non-empty lines are generic entries.

Usage:
    config_diff.py BEFORE AFTER [--json] [--strict] [--explain REGEX]...

    --json           emit a machine-readable JSON report instead of text
    --strict         exit 1 on ANY delta, including informational ones
    --explain REGEX  mark findings whose text matches REGEX as "explained"
                     (e.g. the firmware version bump a patch legitimately
                     causes). Repeatable. Explained findings are listed but
                     do not affect the exit code.

Exit codes:
    0  no unexplained security-relevant findings (MEDIUM or above)
    1  unexplained security-relevant findings present (or any delta, --strict)
    2  usage / I/O / parse error

Defensive use only. This tool reads exports; it never connects to a device.
"""

import argparse
import hashlib
import json
import re
import sys

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

SECURITY_SETTING_RE = re.compile(
    r"(ssh|telnet|auth|admin|password|passwd|acl|access|firewall|logging|"
    r"audit|tls|ssl|session|timeout|snmp|radius|ldap|saml|mfa|2fa|totp|"
    r"remote|mgmt|management)",
    re.IGNORECASE,
)

SSH_KEY_RE = re.compile(
    r"^(ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-\S+|sk-ssh-ed25519\S*|sk-ecdsa-\S+)\s+\S+"
)

ACCOUNT_KEYS = ("accounts", "users", "admins", "admin_accounts", "local_users")
KEY_KEYS = ("ssh_keys", "authorized_keys", "ssh_authorized_keys", "public_keys")
TOKEN_KEYS = ("api_tokens", "tokens", "api_keys")


def sha256_text(s):
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()


def key_fingerprint(material):
    """Short, non-sensitive identifier for a key: truncated SHA-256."""
    return "SHA256:" + sha256_text(material)[:16]


def flatten(obj, prefix=""):
    """Flatten nested dicts/lists-of-scalars into {dot.path: value}."""
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        if all(not isinstance(x, (dict, list)) for x in obj):
            out[prefix] = json.dumps(obj, sort_keys=True)
        else:
            for i, v in enumerate(obj):
                out.update(flatten(v, f"{prefix}[{i}]"))
    else:
        out[prefix] = obj
    return out


def first_present(d, names):
    for n in names:
        if n in d and isinstance(d[n], list):
            return d[n]
    return []


def extract_json_snapshot(data):
    snap = {"accounts": {}, "keys": {}, "tokens": {}, "settings": {}, "entries": set()}

    for item in first_present(data, ACCOUNT_KEYS):
        if isinstance(item, dict):
            name = item.get("username") or item.get("name") or item.get("id") or "<unnamed>"
            role = item.get("role") or item.get("privileges") or item.get("type") or ""
            snap["accounts"][str(name)] = str(role)
        else:
            snap["accounts"][str(item)] = ""

    for item in first_present(data, KEY_KEYS):
        if isinstance(item, dict):
            material = item.get("key") or item.get("material") or item.get("public_key") or ""
            owner = item.get("owner") or item.get("user") or ""
            snap["keys"][key_fingerprint(str(material))] = str(owner)
        else:
            snap["keys"][key_fingerprint(str(item))] = ""

    for item in first_present(data, TOKEN_KEYS):
        if isinstance(item, dict):
            tid = item.get("id") or item.get("name") or "<unnamed>"
            raw = item.get("value") or item.get("value_hash") or item.get("secret") or ""
            snap["tokens"][str(tid)] = sha256_text(str(raw))[:16]
        else:
            snap["tokens"][str(item)] = ""

    consumed = set(ACCOUNT_KEYS) | set(KEY_KEYS) | set(TOKEN_KEYS)
    rest = {k: v for k, v in data.items() if k not in consumed}
    snap["settings"] = flatten(rest)
    return snap


def extract_text_snapshot(text):
    snap = {"accounts": {}, "keys": {}, "tokens": {}, "settings": {}, "entries": set()}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if SSH_KEY_RE.match(line):
            parts = line.split()
            material = " ".join(parts[:2])
            comment = parts[2] if len(parts) > 2 else ""
            snap["keys"][key_fingerprint(material)] = comment
            continue
        m = re.match(r"^([A-Za-z0-9_.\-/ ]{1,80})\s*[=:]\s*(.+)$", line)
        if m:
            snap["settings"][m.group(1).strip()] = m.group(2).strip()
        else:
            snap["entries"].add(line)
    return snap


def load_snapshot(path):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read()
    try:
        data = json.loads(content)
        if isinstance(data, dict):
            return extract_json_snapshot(data)
    except (json.JSONDecodeError, ValueError):
        pass
    return extract_text_snapshot(content)


def is_admin(role):
    return bool(re.search(r"(admin|root|super|operator|privileged)", role or "", re.IGNORECASE))


def diff_snapshots(before, after):
    findings = []  # (severity, category, message)

    # --- accounts ---
    for name, role in after["accounts"].items():
        if name not in before["accounts"]:
            sev = "CRITICAL" if is_admin(role) else "HIGH"
            findings.append((sev, "account-added",
                             f"account ADDED: {name} (role: {role or 'unspecified'})"))
        elif before["accounts"][name] != role:
            sev = "CRITICAL" if is_admin(role) and not is_admin(before["accounts"][name]) else "HIGH"
            findings.append((sev, "account-role-changed",
                             f"account ROLE CHANGED: {name}: '{before['accounts'][name]}' -> '{role}'"))
    for name in before["accounts"]:
        if name not in after["accounts"]:
            findings.append(("HIGH", "account-removed", f"account REMOVED: {name}"))

    # --- ssh keys ---
    for fp, owner in after["keys"].items():
        if fp not in before["keys"]:
            findings.append(("CRITICAL", "ssh-key-added",
                             f"SSH key ADDED: {fp}" + (f" (owner/comment: {owner})" if owner else "")))
    for fp, owner in before["keys"].items():
        if fp not in after["keys"]:
            findings.append(("MEDIUM", "ssh-key-removed",
                             f"SSH key REMOVED: {fp}" + (f" (owner/comment: {owner})" if owner else "")))

    # --- api tokens ---
    for tid, vhash in after["tokens"].items():
        if tid not in before["tokens"]:
            findings.append(("HIGH", "token-added", f"API token ADDED: {tid}"))
        elif before["tokens"][tid] != vhash:
            findings.append(("HIGH", "token-changed", f"API token VALUE CHANGED: {tid}"))
    for tid in before["tokens"]:
        if tid not in after["tokens"]:
            findings.append(("MEDIUM", "token-removed", f"API token REMOVED: {tid}"))

    # --- settings ---
    all_keys = set(before["settings"]) | set(after["settings"])
    for k in sorted(all_keys):
        bv, av = before["settings"].get(k), after["settings"].get(k)
        if bv != av:
            sev = "HIGH" if SECURITY_SETTING_RE.search(k) else "LOW"
            findings.append((sev, "setting-changed",
                             f"setting CHANGED: {k}: {bv!r} -> {av!r}"))

    # --- generic text entries ---
    for line in sorted(after["entries"] - before["entries"]):
        findings.append(("LOW", "entry-added", f"entry ADDED: {line}"))
    for line in sorted(before["entries"] - after["entries"]):
        findings.append(("LOW", "entry-removed", f"entry REMOVED: {line}"))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f[0]], f[1], f[2]))
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(description="Diff two configuration snapshots; flag security-relevant deltas.")
    ap.add_argument("before", help="pre-change snapshot (JSON or text)")
    ap.add_argument("after", help="post-change snapshot (JSON or text)")
    ap.add_argument("--json", action="store_true", help="emit JSON report")
    ap.add_argument("--strict", action="store_true", help="exit 1 on any delta at all")
    ap.add_argument("--explain", action="append", default=[], metavar="REGEX",
                    help="findings matching REGEX are 'explained' and do not affect the exit code (repeatable)")
    args = ap.parse_args(argv)

    try:
        before = load_snapshot(args.before)
        after = load_snapshot(args.after)
    except OSError as exc:
        print(f"error: cannot read snapshot: {exc}", file=sys.stderr)
        return 2

    explain_res = []
    for pat in args.explain:
        try:
            explain_res.append(re.compile(pat, re.IGNORECASE))
        except re.error as exc:
            print(f"error: bad --explain regex {pat!r}: {exc}", file=sys.stderr)
            return 2

    findings = []
    for sev, cat, msg in diff_snapshots(before, after):
        explained = any(r.search(msg) for r in explain_res)
        findings.append({"severity": sev, "category": cat, "message": msg, "explained": explained})

    unexplained = [f for f in findings if not f["explained"]]
    security_relevant = [f for f in unexplained if SEVERITY_ORDER[f["severity"]] <= SEVERITY_ORDER["MEDIUM"]]
    if args.strict:
        failed = len(unexplained) > 0
    else:
        failed = len(security_relevant) > 0

    verdict = "FAIL" if failed else "PASS"
    if args.json:
        print(json.dumps({
            "verdict": verdict,
            "strict": args.strict,
            "counts": {
                "total": len(findings),
                "unexplained": len(unexplained),
                "security_relevant_unexplained": len(security_relevant),
            },
            "findings": findings,
        }, indent=2))
    else:
        print(f"config-diff verdict: {verdict}")
        print(f"findings: {len(findings)} total, {len(unexplained)} unexplained, "
              f"{len(security_relevant)} unexplained security-relevant (MEDIUM+)")
        if findings:
            print()
            for f in findings:
                tag = " [explained]" if f["explained"] else ""
                print(f"[{f['severity']}] ({f['category']}) {f['message']}{tag}")
        else:
            print("snapshots are identical in accounts, keys, tokens, and settings.")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
