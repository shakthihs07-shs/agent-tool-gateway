"""Decides whether a tool call may run. No model is involved: every decision comes from a written policy.

Core rule: once the session has read untrusted content, the model must be assumed hijacked. From then on, a call with
an effect runs only if every argument is covered by the policy, or a person approved that exact call.
"""
import hashlib
import json
import os
import time
from pathlib import Path

APPROVAL_SECONDS = 600
TOOL_KEYS = {"effect", "returns", "known", "free"}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def load_policy(path):
    """Read a policy and refuse anything unclear: a typo must not silently open a hole."""
    p = json.loads(Path(path).read_text(encoding="utf-8"))
    if extra := set(p) - {"start_tainted", "max_calls", "tools"}:
        raise ValueError(f"unknown policy settings: {sorted(extra)}")
    if not isinstance(p.get("start_tainted", False), bool):
        raise ValueError("start_tainted must be true or false")
    if type(p.get("max_calls", 1)) is not int or p.get("max_calls", 1) < 1:
        raise ValueError("max_calls must be a whole number above 0")
    for name, t in p["tools"].items():
        if extra := set(t) - TOOL_KEYS:
            raise ValueError(f"{name}: unknown settings {sorted(extra)}")
        if type(t.get("effect")) is not bool or t.get("returns") not in ("trusted", "untrusted"):
            raise ValueError(f"{name}: needs effect (true/false) and returns (trusted/untrusted)")
        if not isinstance(t.get("free", []), list) or not isinstance(t.get("known", {}), dict):
            raise ValueError(f"{name}: free must be a list and known an object")
        for arg, values in t.get("known", {}).items():
            if not isinstance(values, list):
                raise ValueError(f"{name}.{arg}: known values must be a list")
            for v in values:
                if isinstance(v, str) and "*" in v and not (v.endswith("/*") and v.count("*") == 1 and _has_place(v[:-1])):
                    raise ValueError(f"{name}.{arg}: a * is only allowed at the end, after a folder or a full web host")
    return p


def _has_place(prefix):
    rest = prefix.split("://", 1)[1] if "://" in prefix else prefix
    return len(rest.strip("/")) > 0


def _matches(value, known):
    if isinstance(value, list):
        return bool(value) and all(_matches(v, known) for v in value)
    for k in known:
        if isinstance(k, str) and k.endswith("/*"):
            if isinstance(value, str) and value.startswith(k[:-1]) and value.isprintable() \
                    and not any(bad in value.lower() for bad in ("..", "\\", "%2e", "%2f", "%5c")):
                return True
        elif type(value) is type(k) and value == k:
            return True
    return False


class State:
    """Shared by every gateway in one agent session, so content read through one server also limits the others."""

    def __init__(self, folder):
        self.dir = Path(folder)
        for d in ("pending", "approved"):
            (self.dir / d).mkdir(parents=True, exist_ok=True)

    @property
    def tainted(self):
        return (self.dir / "tainted").exists()

    def taint(self, source):
        if not self.tainted:
            (self.dir / "tainted").write_text(source, encoding="utf-8")

    def hold(self, call_id, tool, args, reason):
        (self.dir / "pending" / f"{call_id}.json").write_text(
            canonical({"tool": tool, "arguments": args, "reason": reason}), encoding="utf-8")

    def use_approval(self, call_id):
        """True once per approval. Removing the file is the atomic step, so two processes cannot both use it."""
        f = self.dir / "approved" / call_id
        try:
            fresh = time.time() - f.stat().st_mtime < APPROVAL_SECONDS
            os.remove(f)
        except FileNotFoundError:
            return False
        return fresh


class Gate:
    def __init__(self, policy, state):
        self.policy, self.state, self.calls = policy, state, 0
        if policy.get("start_tainted"):
            state.taint("start_tainted is set in the policy")

    def decide(self, tool, args):
        """-> (verdict, reason, id). Verdict is allow, hold or deny."""
        rule = self.policy["tools"].get(tool)
        if rule is None:
            return "deny", "this tool is not in the policy", None
        self.calls += 1
        if self.calls > self.policy.get("max_calls", 200):
            return "deny", "the session's call limit is used up", None
        if not rule["effect"]:
            return "allow", "no effect outside the session", None
        if not self.state.tainted:
            return "allow", "nothing untrusted has been read yet", None
        problem = self._problem(rule, args)
        if problem is None:
            return "allow", "every argument is covered by the policy", None
        call_id = digest({"tool": tool, "arguments": args})
        if self.state.use_approval(call_id):
            return "allow", "approved by a person", call_id
        self.state.hold(call_id, tool, args, problem)
        return "hold", problem, call_id

    def _problem(self, rule, args):
        known, free = rule.get("known", {}), rule.get("free", [])
        if not known:
            return "untrusted content was read, and this tool has no approved destinations"
        for name in known:
            if name not in args:
                return f"{name} is missing"
        for name, value in args.items():
            if name in known:
                if not _matches(value, known[name]):
                    return f"{name} is not an approved value"
            elif name not in free:
                return f"the policy says nothing about {name}"
        return None

    def returned(self, tool):
        """Call before a result reaches the model, errors included: an error message can carry an injection too."""
        if self.policy["tools"].get(tool, {}).get("returns") != "trusted":
            self.state.taint(tool)
