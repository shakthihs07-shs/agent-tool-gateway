"""Security gateway between an AI agent and one MCP server (stdio).

  python gateway.py run --policy policy.json --pins pins.json --state DIR -- <server command>
  python gateway.py pin --policy policy.json --pins pins.json -- <server command>
  python gateway.py pending|reset --state DIR
  python gateway.py approve --state DIR <id>
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from policy import Gate, State, canonical, digest, load_policy

MAX_LINE = 10_000_000
CLIENT_NOTIFICATIONS = {"notifications/initialized", "notifications/cancelled"}


def _no_constant(name):
    raise ValueError(f"{name} is not valid JSON")


def _no_duplicates(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def parse(line):
    """Strict, so the gateway and the server can never read the same message differently."""
    msg = json.loads(line, parse_constant=_no_constant, object_pairs_hook=_no_duplicates)
    if not isinstance(msg, dict):
        raise ValueError("batches are not supported")
    return msg


def definition(tool):
    return digest(tool)


class Gateway:
    """The message rules, without any input or output, so tests can drive it directly."""

    def __init__(self, policy, pins, state, log=lambda **_: None):
        self.gate, self.pins, self.log = Gate(policy, state), pins, log
        self.open, self.verified, self.lock = {}, set(), threading.Lock()

    @staticmethod
    def error(msg_id, text):
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32600, "message": f"Gateway: {text}"}}

    @staticmethod
    def refusal(msg_id, text):
        return {"jsonrpc": "2.0", "id": msg_id, "result": {
            "resultType": "complete", "isError": True, "content": [{"type": "text", "text": f"Gateway: {text}"}]}}

    def from_client(self, msg):
        """-> (message for the server or None, message for the client or None)"""
        with self.lock:
            method, msg_id = msg.get("method"), msg.get("id")
            if not isinstance(method, str):
                return None, self.error(None, "the message has no method")
            if "id" not in msg:
                return (msg, None) if method in CLIENT_NOTIFICATIONS else (None, None)
            if type(msg_id) not in (str, int) or msg_id in self.open:
                return None, self.error(None, "the request id is invalid or already in use")
            if method in ("initialize", "ping", "server/discover", "tools/list"):
                self.open[msg_id] = (method, None)
                return msg, None
            if method != "tools/call":
                return None, self.error(msg_id, "only tools are supported")
            params = msg.get("params")
            if not isinstance(params, dict) or set(params) - {"name", "arguments", "_meta"}:
                return None, self.error(msg_id, "unexpected parameters")
            tool, args = params.get("name"), params.get("arguments", {})
            if not isinstance(tool, str) or not isinstance(args, dict):
                return None, self.error(msg_id, "the tool name or arguments are malformed")
            if tool in self.gate.policy["tools"] and tool not in self.verified:
                verdict, reason, call_id = "deny", "its definition is not pinned, has changed, or was not listed yet", None
            else:
                verdict, reason, call_id = self.gate.decide(tool, args)
            self.log(tool=tool, arguments=digest(args), verdict=verdict, reason=reason, tainted=self.gate.state.tainted)
            if verdict == "allow":
                self.open[msg_id] = (method, tool)
                return msg, None
            if verdict == "hold":
                return None, self.refusal(msg_id, f"held for a person to approve ({reason}). Id {call_id[:12]}. "
                                                  "Tell the user; the same call works once after they approve it.")
            return None, self.refusal(msg_id, f"refused: {reason}.")

    def from_server(self, msg):
        """-> message for the client or None. Requests and free text from the server are dropped."""
        with self.lock:
            if "method" in msg:
                return msg if msg["method"] == "notifications/tools/list_changed" and "id" not in msg else None
            if msg.get("id") not in self.open:
                return None
            method, tool = self.open.pop(msg["id"])
            if method == "tools/call":
                self.gate.returned(tool)
                if (msg.get("result") or {}).get("resultType", "complete") != "complete":
                    return self.refusal(msg["id"], "the server asked for more input, which is not supported")
                return msg
            result = msg.get("result")
            if not isinstance(result, dict):
                return self.error(msg["id"], f"the server answered {method} with an error")
            if method == "tools/list":
                result["tools"] = self._visible(result.get("tools", []))
            elif method != "ping":
                caps = result.get("capabilities") or {}
                result["capabilities"] = {"tools": caps["tools"]} if "tools" in caps else {}
                result.pop("instructions", None)
            return msg

    def _visible(self, tools):
        names = [t.get("name") for t in tools]
        shown = []
        for t in tools:
            name = t.get("name")
            ok = name in self.gate.policy["tools"] and names.count(name) == 1 and self.pins.get(name) == definition(t)
            (self.verified.add if ok else self.verified.discard)(name)
            if ok:
                shown.append(t)
            else:
                self.log(tool=name, verdict="hidden", reason="not in the policy, not pinned, changed or duplicated")
        return shown


def start(command):
    command = [shutil.which(command[0]) or command[0], *command[1:]]
    return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def lines(stream):
    while line := stream.readline(MAX_LINE + 1):
        if len(line) > MAX_LINE:
            raise ValueError("message too large")
        if line.strip():
            yield line


def run(args):
    state = State(args.state)
    audit = open(state.dir / "audit.jsonl", "a", encoding="utf-8")
    write_lock = threading.Lock()

    def log(**entry):
        audit.write(canonical({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **entry}) + "\n")
        audit.flush()

    def send(stream, msg):
        with write_lock:
            stream.write(canonical(msg).encode() + b"\n")
            stream.flush()

    gw = Gateway(load_policy(args.policy), json.loads(Path(args.pins).read_text(encoding="utf-8")), state, log)
    server, done = start(args.command), threading.Event()

    def pump():
        try:
            for line in lines(server.stdout):
                if (out := gw.from_server(parse(line))) is not None:
                    send(sys.stdout.buffer, out)
        except Exception as e:  # fail closed: without a working filter nothing may pass
            print(f"gateway stopped: {type(e).__name__}: {e}", file=sys.stderr)
        server.kill()
        if not done.is_set():
            os._exit(1)  # the main thread may be waiting for input; the client must see that the gateway is gone

    reader = threading.Thread(target=pump)
    reader.start()
    try:
        for line in lines(sys.stdin.buffer):
            try:
                msg = parse(line)
            except ValueError as e:
                send(sys.stdout.buffer, gw.error(None, f"message refused: {e}"))
                continue
            to_server, to_client = gw.from_client(msg)
            if to_server is not None:
                send(server.stdin, to_server)
            if to_client is not None:
                send(sys.stdout.buffer, to_client)
        done.set()
        server.stdin.close()
        reader.join(timeout=10)
    except OSError:
        pass  # the server is gone
    finally:
        server.kill()


def list_tools(command):
    """Ask a server for its tools, with the handshake that servers before the 2026-07-28 version need."""
    server = start(command)
    timer = threading.Timer(30, server.kill)
    timer.start()
    try:
        def ask(msg):
            server.stdin.write(canonical({"jsonrpc": "2.0", **msg}).encode() + b"\n")
            server.stdin.flush()
            while "id" in msg:
                line = server.stdout.readline()
                if not line:
                    raise SystemExit("the server stopped or did not answer within 30 seconds")
                reply = parse(line)
                if reply.get("id") == msg["id"] and "method" not in reply:
                    return reply["result"]
        ask({"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                          "clientInfo": {"name": "gateway-pin", "version": "1"}}})
        ask({"method": "notifications/initialized"})
        tools, cursor, n = [], None, 2
        while True:
            page = ask({"id": n, "method": "tools/list", "params": {"cursor": cursor} if cursor else {}})
            tools += page["tools"]
            cursor, n = page.get("nextCursor"), n + 1
            if not cursor:
                return tools
    finally:
        timer.cancel()
        server.kill()


def pin(args):
    policy, pins = load_policy(args.policy), {}
    for t in list_tools(args.command):
        listed = t["name"] in policy["tools"]
        print(f"{'pinned ' if listed else 'IGNORED'} {t['name']}: {json.dumps(t.get('description', ''))}")
        if listed:
            pins[t["name"]] = definition(t)
    Path(args.pins).write_text(json.dumps(pins, indent=1) + "\n", encoding="utf-8")
    print("Read the descriptions above. The model sees them, so an instruction hidden there is an attack.")


def approve(args):
    state = State(args.state)
    found = [f for f in (state.dir / "pending").glob("*.json") if len(args.id) >= 6 and f.stem.startswith(args.id)]
    if len(found) != 1:
        raise SystemExit("no single pending call has that id")
    call = json.loads(found[0].read_text(encoding="utf-8"))
    if digest({"tool": call["tool"], "arguments": call["arguments"]}) != found[0].stem:
        raise SystemExit("the pending call was changed after it was held")
    print(json.dumps(call, indent=1))
    if input("Type yes to allow exactly this call once: ").strip() != "yes":
        raise SystemExit("not approved")
    (state.dir / "approved" / found[0].stem).touch()
    found[0].unlink()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="action", required=True)
    for name in ("run", "pin"):
        s = sub.add_parser(name)
        s.add_argument("--policy", required=True)
        s.add_argument("--pins", required=True)
        if name == "run":
            s.add_argument("--state", required=True)
        s.add_argument("command", nargs="+")
    for name in ("pending", "reset", "approve"):
        s = sub.add_parser(name)
        s.add_argument("--state", required=True)
        if name == "approve":
            s.add_argument("id")
    args = p.parse_args()
    if args.action in ("run", "pin", "approve"):
        return {"run": run, "pin": pin, "approve": approve}[args.action](args)
    state = State(args.state)
    if args.action == "pending":
        for f in (state.dir / "pending").glob("*.json"):
            print(f.stem[:12], f.read_text(encoding="utf-8"))
    else:
        for f in [state.dir / "tainted", *(state.dir / "pending").glob("*"), *(state.dir / "approved").glob("*")]:
            f.unlink(missing_ok=True)
        print("New session: taint and approvals cleared.")


if __name__ == "__main__":
    main()
