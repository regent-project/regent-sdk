# regent-sdk's Ansible strategy plugin (written into each run's directory by the
# SDK). Ansible's `linear` strategy, plus cooperative cancellation: once the file
# named by REGENT_CANCEL_FILE exists, no new task starts. The running task ends
# normally, then only notified handlers still run (so a changed configuration
# still gets its restart), and the play ends.
from __future__ import annotations

DOCUMENTATION = """
    name: regent
    short_description: linear, stopping between tasks when regent-sdk cancels the run
    description:
      - Ansible's linear strategy; stops starting tasks once regent-sdk asks it to.
"""

import json
import os
import sys

from ansible.playbook.handler import Handler
from ansible.plugins.strategy.linear import StrategyModule as LinearStrategy

META_ACTIONS = ("meta", "ansible.builtin.meta", "ansible.legacy.meta")


def _flushes_handlers(task):
    return task.action in META_ACTIONS and task.args.get("_raw_params") == "flush_handlers"


class StrategyModule(LinearStrategy):
    def __init__(self, tqm):
        super().__init__(tqm)
        self._regent_cancel_file = os.environ.get("REGENT_CANCEL_FILE")
        self._regent_stopped = False

    def _regent_cancelled(self):
        return bool(self._regent_cancel_file) and os.path.exists(self._regent_cancel_file)

    def _get_next_task_lockstep(self, hosts, iterator):
        while True:
            host_tasks = super()._get_next_task_lockstep(hosts, iterator)
            tasks = [task for _, task in host_tasks if task is not None]
            # ansible-core 2.15 ends with `(host, None)` pairs, later ones with `[]`
            if not tasks or not self._regent_cancelled():
                return host_tasks
            if any(isinstance(task, Handler) or _flushes_handlers(task) for task in tasks):
                return host_tasks
            if not self._regent_stopped:
                self._regent_stopped = True
                sys.stdout.write("REGENT-EVENT " + json.dumps({"event": "cancelled"}) + "\n")
                sys.stdout.flush()
