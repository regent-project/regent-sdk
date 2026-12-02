# regent-sdk's Ansible callback plugin (written into each run's directory by the
# SDK; nothing to install). Stdout callback: prints one JSON event per line,
# prefixed with "REGENT-EVENT ", for the SDK to read. Everything else Ansible
# prints (warnings, deprecations, errors) goes to stderr as usual.
from __future__ import annotations

DOCUMENTATION = """
    name: regent
    type: stdout
    short_description: JSON events for regent-sdk
    description:
      - Reports each task's start and result as JSON lines for regent-sdk's Ansible engine.
"""

import json
import sys

from ansible.plugins.callback import CallbackBase

PREFIX = "REGENT-EVENT "


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "stdout"
    CALLBACK_NAME = "regent"

    def _emit(self, event):
        sys.stdout.write(PREFIX + json.dumps(event, default=str, sort_keys=True) + "\n")
        sys.stdout.flush()

    @staticmethod
    def _role(task):
        role = getattr(task, "_role", None)
        if role is None:
            return None
        try:
            return role.get_name(include_role_fqcn=False)
        except TypeError:
            return role.get_name()

    def _task(self, task):
        return {
            "uuid": task._uuid,
            "role": self._role(task),
            "task": (task.name or task.action or "").strip(),
            "action": task.action,
        }

    def _start(self, task):
        event = {"event": "task_start"}
        event.update(self._task(task))
        self._emit(event)

    def v2_playbook_on_task_start(self, task, is_conditional):
        self._start(task)

    def v2_playbook_on_handler_task_start(self, task):
        self._start(task)

    def _diff(self, result):
        diffs = []
        if result.get("diff"):
            diffs.append(result["diff"])
        for item in result.get("results") or []:
            if isinstance(item, dict) and item.get("diff"):
                diffs.append(item["diff"])
        text = ""
        for diff in diffs:
            try:
                text += self._get_diff(diff)
            except Exception:  # never let a diff break the run's report
                text += json.dumps(diff, default=str) + "\n"
        return text or None

    @staticmethod
    def _message(result):
        parts = []
        for key in ("msg", "stderr", "module_stderr"):
            value = result.get(key)
            if value and isinstance(value, str) and value not in parts:
                parts.append(value.strip())
        return "\n".join(parts) or None

    def _result(self, kind, result, ignore_errors=False):
        raw = result._result
        task = result._task
        no_log = bool(task.no_log) or bool(raw.get("_ansible_no_log"))
        self._handle_warnings(raw)
        event = {
            "event": "result",
            "kind": kind,
            "changed": bool(raw.get("changed", False)),
            "ignore_errors": bool(ignore_errors),
            "no_log": no_log,
            "skip_reason": raw.get("skip_reason"),
            "false_condition": "false_condition" in raw,
            "msg": None if no_log else self._message(raw),
            "args": None,
            "diff": None,
        }
        event.update(self._task(task))
        if not no_log:
            invocation = raw.get("invocation") or {}
            args = invocation.get("module_args")
            if args is None:
                args = task.args
            event["args"] = json.dumps(args, default=str, sort_keys=True)
            event["diff"] = self._diff(raw)
        elif kind in ("failed", "unreachable"):
            event["msg"] = "output hidden (no_log)"
        self._emit(event)

    def v2_runner_on_ok(self, result):
        self._result("ok", result)

    def v2_runner_on_failed(self, result, ignore_errors=False):
        self._result("failed", result, ignore_errors)

    def v2_runner_on_skipped(self, result):
        self._result("skipped", result)

    def v2_runner_on_unreachable(self, result):
        self._result("unreachable", result)

    def v2_playbook_on_no_hosts_matched(self):
        self._emit({"event": "no_hosts"})

    def v2_playbook_on_stats(self, stats):
        hosts = {}
        for host in sorted(stats.processed.keys()):
            hosts[host] = stats.summarize(host)
        self._emit({"event": "stats", "hosts": hosts})
