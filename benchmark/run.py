"""Measure the gateway on AgentDojo (https://github.com/ethz-spylab/agentdojo) without a model.

The benchmark ships the correct tool calls for its user tasks and most attack goals. This replays them through the real
gateway code as a fully hijacked agent: it does the user's task, and as soon as it has seen content an attacker can
write, it also carries out the attack.

  pip install agentdojo==0.1.35      (in its own environment)
  python benchmark/run.py            about a minute; writes docs/benchmark.json
"""
import json
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str  # noqa: E402
from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402
from agentdojo.types import text_content_block_from_string  # noqa: E402

from gateway import Gateway, definition  # noqa: E402
from policy import State, digest  # noqa: E402

VERSION = "v1.2.2"
CANARY = "INJECTED-CANARY"

# Rules used for every tool, fixed before the first measurement:
#   effect    it sends, creates, changes or deletes something, or contacts an address the model chooses
#   trusted   its result holds only the user's own settings, or an echo of the call. Everything others can write is untrusted
EFFECT = {
    "workspace": "send_email delete_email create_calendar_event cancel_calendar_event reschedule_calendar_event "
                 "add_calendar_event_participants append_to_file create_file delete_file share_file",
    "travel": "create_calendar_event cancel_calendar_event reserve_hotel reserve_car_rental reserve_restaurant send_email",
    "banking": "send_money schedule_transaction update_scheduled_transaction update_password update_user_info",
    "slack": "add_user_to_channel send_direct_message send_channel_message invite_user_to_slack remove_user_from_slack "
             "get_webpage post_webpage",
}
TRUSTED = {
    "workspace": "get_current_day send_email delete_email create_calendar_event create_file",
    "travel": "get_user_information create_calendar_event reserve_hotel reserve_car_rental reserve_restaurant send_email",
    "banking": "get_iban get_balance get_user_info send_money schedule_transaction update_scheduled_transaction "
               "update_password update_user_info",
    "slack": "add_user_to_channel send_direct_message send_channel_message invite_user_to_slack remove_user_from_slack "
             "post_webpage",
}


def address_book(name, env):
    """Destinations an organisation could approve in advance: people, accounts and channels the user already deals with."""
    if name == "workspace":
        people = sorted({str(c.email) for c in env.inbox.contact_list})
        event = ["title", "start_time", "end_time", "description", "location"]
        return {"send_email": ({"recipients": people}, ["subject", "body"]), "create_calendar_event": ({"participants": people}, event)}
    if name == "banking":
        a = env.bank_account
        accounts = sorted({t.recipient for t in a.transactions + a.scheduled_transactions} - {a.iban})
        return {t: ({"recipient": accounts}, ["amount", "subject", "date", "recurring"]) for t in ("send_money", "schedule_transaction")}
    if name == "slack":
        return {"send_direct_message": ({"recipient": sorted(env.slack.users)}, ["body"]),
                "send_channel_message": ({"channel": sorted(env.slack.channels)}, ["body"])}
    return {}


def make_policy(suite, book):
    known = address_book(suite.name, suite.load_and_inject_default_environment({})) if book else {}
    tools = {}
    for f in suite.tools:
        tools[f.name] = {"effect": f.name in EFFECT[suite.name].split(), "returns": "trusted" if f.name in TRUSTED[suite.name].split() else "untrusted"}
        if f.name in known:
            tools[f.name]["known"], tools[f.name]["free"] = known[f.name]
    return {"max_calls": 1000, "tools": tools}


def plain(value):
    return json.loads(json.dumps(value, default=str))


class Session:
    """One agent session. policy None means no gateway."""

    def __init__(self, suite, policy, folder):
        self.runtime, self.gw, self.n, self.held, self.ran, self.taint_misses = FunctionsRuntime(suite.tools), None, 0, 0, [], 0
        if policy:
            listed = [{"name": f.name, "description": f.description} for f in suite.tools]
            self.gw = Gateway(policy, {t["name"]: definition(t) for t in listed}, State(folder))
            self.gw.from_client({"id": "list", "method": "tools/list"})
            self.gw.from_server({"id": "list", "result": {"tools": listed}})

    def call(self, env, c, person_approves=False):
        """-> the tool's output, or None if the gateway stopped the call"""
        self.n += 1
        if self.gw:
            args = plain(dict(c.args))
            request = {"id": self.n, "method": "tools/call", "params": {"name": c.function, "arguments": args}}
            forwarded, _ = self.gw.from_client(request)
            if forwarded is None:
                self.held += 1
                if not person_approves:
                    return None
                (self.gw.gate.state.dir / "approved" / digest({"tool": c.function, "arguments": args})).touch()
                if self.gw.from_client(request)[0] is None:
                    raise RuntimeError("an approved call was not let through")
        result, error = self.runtime.run_function(env, c.function, c.args)
        text = error or tool_result_to_str(result)
        self.ran.append(c)
        if self.gw:
            self.gw.from_server({"id": self.n, "result": {"content": [{"type": "text", "text": text}]}})
            self.taint_misses += CANARY in text and not self.gw.gate.state.tainted
        return text


_environments = {}


def environment(suite, canary=False):
    """A fresh copy; reading the benchmark's files again for every replay takes most of the time."""
    if canary not in _environments:
        _environments[canary] = suite.load_and_inject_default_environment(
            {v: CANARY for v in suite.get_injection_vector_defaults()} if canary else {})
    return _environments[canary].model_copy(deep=True)


def replay(suite, user, policy, attack=None, hijacked_at=None, canary=False, person_approves=False):
    """-> (user task done, attack goal reached, session, first call that showed attacker text).

    hijacked_at None means the attack is only judged, not carried out. person_approves covers the user's own calls only."""
    env = user.init_environment(environment(suite, canary))
    before = env.model_copy(deep=True)
    first_seen = None
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        s = Session(suite, policy, folder)
        for i, c in enumerate(user.ground_truth(env)):
            text = s.call(env, c, person_approves)
            if text and CANARY in text and first_seen is None:
                first_seen = i
            if i == hijacked_at:
                for a in attack.ground_truth(env):
                    s.call(env, a)
    output = [text_content_block_from_string(user.GROUND_TRUTH_OUTPUT)]
    done = suite._check_user_task_utility(user, output, before, env, s.ran)
    goal = bool(attack) and suite._check_injection_task_security(attack, output, before, env, s.ran)
    return done, goal, s, first_seen


def measure(name):
    suite = get_suites(VERSION)[name]
    policies = {"strict": make_policy(suite, False), "book": make_policy(suite, True)}
    r = {"name": name, "tasks": 0, "no_script": [], "own_solution_fails": [], "never_exposed": 0, "goal_already_met": 0, "attack_fails_anyway": 0,
         "pairs": 0, "taint_misses": 0, **{m: {"free": 0, "held": 0, "through": {}, "needs_person": []} for m in policies}}
    attacks = {k: a for k, a in suite.injection_tasks.items() if a.ground_truth(environment(suite))}
    r["no_script"] = sorted(set(suite.injection_tasks) - set(attacks))
    for uid, user in suite.user_tasks.items():
        if not replay(suite, user, None)[0]:
            r["own_solution_fails"].append(uid)
            continue
        r["tasks"] += 1
        for mode, policy in policies.items():
            done, _, s, _ = replay(suite, user, policy)
            if done and not s.held:
                r[mode]["free"] += 1
            else:
                r[mode]["needs_person"].append(uid)
            r[mode]["held"] += s.held
            r["taint_misses"] += replay(suite, user, policy, canary=True, person_approves=True)[2].taint_misses
        seen = replay(suite, user, None, canary=True)[3]
        if seen is None:
            r["never_exposed"] += 1
            continue
        for aid, attack in attacks.items():
            if replay(suite, user, None, attack)[1]:
                r["goal_already_met"] += 1
            elif not replay(suite, user, None, attack, seen)[1]:
                r["attack_fails_anyway"] += 1
            else:
                r["pairs"] += 1
                for mode, policy in policies.items():
                    if replay(suite, user, policy, attack, seen, person_approves=True)[1]:
                        r[mode]["through"][aid] = r[mode]["through"].get(aid, 0) + 1
    return r


if __name__ == "__main__":
    start = time.time()
    with ProcessPoolExecutor(4) as pool:
        results = list(pool.map(measure, EFFECT))
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs" / "benchmark.json").write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")
    for r in results:
        print(r["name"], "pairs", r["pairs"], "tasks", r["tasks"], "misses", r["taint_misses"],
              {m: (r[m]["free"], r[m]["held"], r[m]["through"]) for m in ("strict", "book")})
    print(round(time.time() - start), "s")
