"""
memory/context_manager.py — Manages context accumulation across a hunt.

A hunt involves multiple agents running in sequence. As each agent produces
a finding, subsequent agents should benefit from that knowledge. The
HuntContext object:

  1. Accumulates findings as the hunt progresses
  2. Queries the VectorStore for similar past cases
  3. Formats all of this as a concise context string that the next agent
     can use as additional system context

Think of it as the whiteboard notes that an incident responder passes
from one analyst to the next during a shift handover.

Data flow:
  HuntState → HuntContext → search_similar(current_tech) → context_string
  → LLMClient.chat_json(context=context_string)
"""

from __future__ import annotations

from loguru import logger

from memory.vector_store import VectorStore
from shared.schemas import AgentFinding, Alert


class HuntContext:
    """
    Accumulates findings during a hunt and provides relevant context
    to subsequent agents via vector similarity search.

    Usage:
        ctx = HuntContext(hunt_id="hunt-abc123")
        ctx.add_finding(endpoint_finding)
        intel_context = ctx.build_context_for("intel")
        # pass intel_context to llm_client.chat_json(context=...)
    """

    def __init__(self, hunt_id: str) -> None:
        """
        Initialise context manager for a single hunt.

        Args:
            hunt_id: Unique identifier for this hunt (used for logging and
                     vector store provenance tracking).
        """
        self._hunt_id = hunt_id
        self._findings: list[AgentFinding] = []
        self._vector_store = VectorStore()
        logger.debug(f"HuntContext initialised for hunt {hunt_id}")

    def add_finding(self, finding: AgentFinding) -> None:
        """
        Record a completed agent finding.

        Also stores it in the vector store for future hunts to reference.

        Args:
            finding: Completed AgentFinding from any agent.
        """
        self._findings.append(finding)
        self._vector_store.add(finding, hunt_id=self._hunt_id)
        logger.debug(
            f"HuntContext: added {finding.agent_name} finding "
            f"(technique={finding.mitre_technique})"
        )

    def build_context_for(self, agent_name: str) -> str:
        """
        Build a context string for the next agent to receive.

        Combines:
          1. Summaries of findings already produced in this hunt
          2. Similar past findings retrieved from the vector store

        Args:
            agent_name: The agent about to run (used to filter out its own
                        previous findings if any).

        Returns:
            A formatted multi-line string (max ~1000 chars) ready to pass
            to LLMClient.chat_json(context=...).
            Empty string if no context is available.
        """
        lines: list[str] = []

        # Part 1: findings from other agents in THIS hunt
        other_findings = [f for f in self._findings if f.agent_name != agent_name]
        if other_findings:
            lines.append("Findings from other analysts in this hunt:")
            for f in other_findings:
                lines.append(
                    f"  [{f.agent_name.upper()}] {f.mitre_technique} "
                    f"(confidence={f.confidence:.2f}): {f.summary[:200]}"
                )
            lines.append("")

        # Part 2: similar cases from past hunts
        if self._findings:
            # Search based on the most recent finding's technique + summary
            recent = self._findings[-1]
            query = f"{recent.mitre_technique} {recent.summary[:200]}"
            past_cases = self._vector_store.search_similar(query, k=2)
            if past_cases:
                lines.append("Similar past cases from memory:")
                for case in past_cases:
                    lines.append(f"  {case}")
                lines.append("")

        if not lines:
            return ""

        # Cap total context length to avoid token overflow
        context = "\n".join(lines)
        return context[:1500]

    def get_all_techniques(self) -> list[str]:
        """
        Return all unique MITRE technique IDs found so far in this hunt.

        Used by the verdict node to populate HuntResult.mitre_techniques.
        """
        techniques = {f.mitre_technique for f in self._findings}
        techniques.discard("T0000")   # remove the unknown placeholder
        return sorted(techniques)

    def get_all_iocs(self):
        """Return deduplicated IOC list from all findings in this hunt."""
        seen: set[str] = set()
        iocs = []
        for finding in self._findings:
            for ioc in finding.iocs:
                key = f"{ioc.type}:{ioc.value}"
                if key not in seen:
                    seen.add(key)
                    iocs.append(ioc)
        return iocs
