"""The 11 war-room agents, each mapped to a real module in the vendored
Hacktool-all tree (``backend/hacktool_engine``).

Nothing here is guessed from marketing names: every ``source`` path was taken
from the upstream repository layout and is checked on disk by
``agent_roster()`` so the client can show which engines are actually present.
"""

from __future__ import annotations

import os

# (agent_id, agent_name, role, source path inside hacktool_engine, colour, cartoon)
AGENTS: list[dict] = [
    {
        "agent_id": "A01",
        "agent_name": "Recon Bot",
        "role": "Attack-surface discovery",
        "source": "recon/",
        "color": "#00D9F5",
        "cartoon": "radar",
    },
    {
        "agent_id": "A02",
        "agent_name": "War Room Orchestrator",
        "role": "Mission routing & evidence merge",
        "source": "recon_orchestrator/",
        "color": "#00F5A0",
        "cartoon": "brain",
    },
    {
        "agent_id": "A03",
        "agent_name": "Web Surface Scanner",
        "role": "HTTP surface & misconfiguration",
        "source": "scanners/ai_attack_surface_scan/",
        "color": "#7C9DFF",
        "cartoon": "globe",
    },
    {
        "agent_id": "A04",
        "agent_name": "DNS Hunter",
        "role": "Subdomain & DNS hygiene",
        "source": "scanners/baddns_scan/",
        "color": "#B388FF",
        "cartoon": "dns",
    },
    {
        "agent_id": "A05",
        "agent_name": "Traffic Analyst",
        "role": "Headers, cookies & session capture",
        "source": "scanners/capture_proxy/",
        "color": "#FF8A00",
        "cartoon": "wave",
    },
    {
        "agent_id": "A06",
        "agent_name": "Secret Hunter",
        "role": "Leaked keys & tokens",
        "source": "scanners/github_secret_hunt/",
        "color": "#FF2A5F",
        "cartoon": "key",
    },
    {
        "agent_id": "A07",
        "agent_name": "Supply-Chain Analyst",
        "role": "Third-party & dependency risk",
        "source": "scanners/supply_chain_analyzer/",
        "color": "#FACC15",
        "cartoon": "box",
    },
    {
        "agent_id": "A08",
        "agent_name": "Vuln Manager",
        "role": "Finding triage & severity",
        "source": "scanners/gvm_scan/",
        "color": "#FF6B9D",
        "cartoon": "shield",
    },
    {
        "agent_id": "A09",
        "agent_name": "CVE Verifier",
        "role": "Weakness verification",
        "source": "scanners/wcvs/",
        "color": "#22D3EE",
        "cartoon": "bug",
    },
    {
        "agent_id": "A10",
        "agent_name": "Code Fixer",
        "role": "Remediation patch writer",
        "source": "scanners/codefix_sandbox/",
        "color": "#34D399",
        "cartoon": "wrench",
    },
    {
        "agent_id": "A11",
        "agent_name": "Skills Librarian",
        "role": "Playbook & skill matching",
        "source": "skills/",
        "color": "#E879F9",
        "cartoon": "book",
    },
]

AGENT_BY_ID: dict[str, dict] = {a["agent_id"]: a for a in AGENTS}

_ENGINE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def agent_roster() -> list[dict]:
    """Return the roster annotated with real on-disk availability."""
    roster = []
    for agent in AGENTS:
        entry = dict(agent)
        entry["installed"] = os.path.exists(os.path.join(_ENGINE_ROOT, agent["source"]))
        roster.append(entry)
    return roster
