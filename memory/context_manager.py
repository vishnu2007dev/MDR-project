# sruthi and vishnu
from __future__ import annotations
from loguru import logger
from memory.vector_store import VectorStore
from shared.schemas import AgentFinding, Alert
class HuntContext:
    def __init__(self, hunt_id: str) -> None:
        self._hunt_id = hunt_id
        self._findings: list[AgentFinding] = []
        self._vector_store = VectorStore()
        logger.debug(f"HuntContext initialised for hunt {hunt_id}")
    def add_finding(self, finding: AgentFinding) -> None:
        self._findings.append(finding)
        self._vector_store.add(finding, hunt_id=self._hunt_id)
        logger.debug(
            f"HuntContext: added {finding.agent_name} finding "
            f"(technique={finding.mitre_technique})"
        )
    def build_context_for(self, agent_name: str) -> str:
        lines: list[str] = []
        other_findings = [f for f in self._findings if f.agent_name != agent_name]
        if other_findings:
            lines.append("Findings from other analysts in this hunt:")
            for f in other_findings:
                lines.append(
                    f"  [{f.agent_name.upper()}] {f.mitre_technique} "
                    f"(confidence={f.confidence:.2f}): {f.summary[:200]}"
                )
            lines.append("")
        if self._findings:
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
        context = "\n".join(lines)
        return context[:1500]
    def get_all_techniques(self) -> list[str]:
        techniques = {f.mitre_technique for f in self._findings}
        return sorted(techniques)
    def get_all_iocs(self):
        seen: set[str] = set()
        iocs = []
        for finding in self._findings:
            for ioc in finding.iocs:
                key = f"{ioc.type}:{ioc.value}"
                if key not in seen:
                    seen.add(key)
                    iocs.append(ioc)
        return iocs
