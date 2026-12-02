"""Example entry points for local Linux process observations and Wazuh."""

from all_os_openedr.agent import JsonLines, LinuxProcesses
from all_os_openedr.plugins import Plugin


class LinuxInit(LinuxProcesses):
    """Keep the process observation for the visible PID 1."""

    def poll(self):
        return [event for event in super().poll() if event["openedr_pid"] == 1]


class WazuhProcessJsonLines(JsonLines):
    """Write process observations using the fields mapped by Wazuh rule 110101."""

    fields = (
        "openedr_source", "openedr_schema", "openedr_event", "openedr_event_id",
        "openedr_host", "openedr_observed_at", "openedr_pid", "openedr_process",
    )

    def write(self, events):
        rows = []
        for event in events:
            if (event.get("openedr_source") != "all-os-openedr" or event.get("openedr_schema") != 1
                    or event.get("openedr_event") != "process.observed"
                    or any(field not in event for field in self.fields)):
                raise ValueError("The Wazuh process example requires complete schema 1 process.observed events")
            rows.append({field: event[field] for field in self.fields})
        super().write(rows)


LINUX_INIT = Plugin("collector", 1, LinuxInit)
WAZUH_PROCESS_JSONL = Plugin("sink", 1, WazuhProcessJsonLines)
