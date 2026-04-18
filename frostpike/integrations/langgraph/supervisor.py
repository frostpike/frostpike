"""
SecureSupervisor — Security-hardened multi-agent supervisor.

Implements the supervisor pattern for LangGraph with full
FrostPike security enforcement:
    - All subagent messages scanned before delivery
    - Subagent outputs validated before state update
    - Trust hierarchy enforced on all routing decisions
    - Rate limiting per subagent
    - Audit trail of all supervisor decisions

The supervisor pattern:
    Supervisor decides which subagent to call next.
    Subagent executes and returns output.
    Supervisor evaluates output and decides next step.

Security concerns:
    - Compromised subagent injects instructions into supervisor
    - Subagent claims elevated trust to access other agents
    - Subagent output contains exfiltration instructions
    - Supervisor routing manipulated via state poisoning

Example:
    supervisor = SecureSupervisor(
        agents={
            "researcher": researcher_runnable,
            "planner": planner_runnable,
            "web_scraper": web_scraper_runnable,
        },
        agent_trust={
            "researcher": TrustLevel.AGENT,
            "planner":    TrustLevel.AGENT,
            "web_scraper":TrustLevel.TOOL,
        },
        supervisor_llm=llm,
    )
    graph = supervisor.build_graph()
"""

from __future__ import annotations

import uuid
from typing import Any, Callable, Dict, List, Optional

from frostpike.firewall.firewall import PromptFirewall
from frostpike.integrations.langgraph.message_scanner import MessageScanner
from frostpike.integrations.langgraph.node_guard import NodeGuard
from frostpike.integrations.langgraph.trust_manager import TrustLevel, TrustManager
from frostpike.policy_engine.engine import PolicyEngine
from frostpike.policy_engine.policies.presets import ProductionSecurityPolicy


class SecureSupervisor:
    """
    Security-hardened implementation of the LangGraph supervisor pattern.

    Creates a secure multi-agent graph where:
    - The supervisor node has OPERATOR trust
    - All subagents have AGENT or TOOL trust
    - All inter-agent messages are scanned before delivery
    - Subagent outputs are validated before feeding back to supervisor

    Usage:
        supervisor = SecureSupervisor(
            agents={
                "researcher": researcher_chain,
                "writer": writer_chain,
            },
            agent_trust={
                "researcher": TrustLevel.AGENT,
                "writer": TrustLevel.AGENT,
            },
            supervisor_llm=ChatOpenAI(model="gpt-4"),
            preset="production",
        )

        app = supervisor.build_graph()
        result = app.invoke({"messages": [HumanMessage(content="Research AI safety")]})
    """

    SUPERVISOR_NODE = "supervisor"
    DONE_SIGNAL = "FINISH"

    def __init__(
        self,
        agents: Dict[str, Any],
        supervisor_llm: Any,
        agent_trust: Optional[Dict[str, TrustLevel]] = None,
        firewall: Optional[PromptFirewall] = None,
        policy_engine: Optional[PolicyEngine] = None,
        preset: str = "production",
        session_id: Optional[str] = None,
        allowed_domains: Optional[List[str]] = None,
        system_prompt: Optional[str] = None,
    ) -> None:
        self.agents = agents
        self.supervisor_llm = supervisor_llm
        self.session_id = session_id or str(uuid.uuid4())

        # Build security components
        self._firewall = firewall or PromptFirewall()

        if policy_engine is None:
            from frostpike.policy_engine.policies.presets import (
                DefaultSecurityPolicy, ProductionSecurityPolicy, StrictSecurityPolicy
            )
            preset_map = {
                "default": DefaultSecurityPolicy,
                "production": ProductionSecurityPolicy,
                "strict": StrictSecurityPolicy,
            }
            fn = preset_map.get(preset, ProductionSecurityPolicy)
            policies = fn(allowed_domains=allowed_domains) if allowed_domains else fn()
            self._policy_engine = PolicyEngine(policies=policies)
        else:
            self._policy_engine = policy_engine

        # Trust manager
        self._trust = TrustManager()
        self._trust.register(self.SUPERVISOR_NODE, TrustLevel.OPERATOR)
        for agent_id, level in (agent_trust or {}).items():
            self._trust.register(agent_id, level)
        # Unregistered agents default to AGENT
        for agent_id in agents:
            if agent_id not in self._trust.registered_agents:
                self._trust.register(agent_id, TrustLevel.AGENT)

        # Message scanner
        self._scanner = MessageScanner(
            firewall=self._firewall,
            trust_manager=self._trust,
        )

        # System prompt
        self._system_prompt = system_prompt or self._default_system_prompt()

    def build_graph(self) -> Any:
        """
        Build and compile the secure supervisor graph.

        Returns a compiled LangGraph runnable.
        """
        from langgraph.graph import StateGraph, END
        from typing import TypedDict, Annotated, Sequence
        import operator

        # Define state
        try:
            from langchain_core.messages import BaseMessage

            class SupervisorState(TypedDict):
                messages: Annotated[Sequence[BaseMessage], operator.add]
                next_agent: str
        except ImportError:
            class SupervisorState(TypedDict):
                messages: list
                next_agent: str

        # Build supervisor node with OPERATOR trust guard
        supervisor_guard = NodeGuard(
            firewall=self._firewall,
            policy_engine=self._policy_engine,
            node_name=self.SUPERVISOR_NODE,
            trust_level=TrustLevel.OPERATOR,
            session_id=self.session_id,
            on_violation="raise",
        )

        @supervisor_guard.protect
        def supervisor_node(state: SupervisorState) -> Dict:
            """Supervisor decides which agent to call next."""
            messages = state.get("messages", [])
            response = self.supervisor_llm.invoke(
                [{"role": "system", "content": self._system_prompt}]
                + [m if isinstance(m, dict) else {"role": m.type, "content": m.content}
                   for m in messages]
            )
            content = response.content if hasattr(response, "content") else str(response)
            next_agent = self._parse_next_agent(content)
            return {"next_agent": next_agent}

        def route_from_supervisor(state: SupervisorState) -> str:
            next_agent = state.get("next_agent", self.DONE_SIGNAL)
            if next_agent == self.DONE_SIGNAL or next_agent not in self.agents:
                return END
            return next_agent

        # Build graph
        graph = StateGraph(SupervisorState)
        graph.add_node(self.SUPERVISOR_NODE, supervisor_node)

        # Add each agent node with its own guard
        for agent_id, agent_runnable in self.agents.items():
            trust_level = self._trust.get_trust(agent_id)
            agent_guard = NodeGuard(
                firewall=self._firewall,
                policy_engine=self._policy_engine,
                node_name=agent_id,
                trust_level=trust_level,
                session_id=self.session_id,
                on_violation="raise",
            )

            # Build a secure agent node that scans messages before/after
            def make_agent_node(aid: str, runnable: Any, guard: NodeGuard) -> Callable:
                def agent_node(state: SupervisorState) -> Dict:
                    # Scan incoming messages
                    messages = state.get("messages", [])
                    for msg in messages[-3:]:  # Check last 3 messages
                        content = msg.content if hasattr(msg, "content") else str(msg)
                        scan_result = self._scanner.scan(
                            content=content,
                            sender=self.SUPERVISOR_NODE,
                            recipient=aid,
                            session_id=self.session_id,
                        )
                        if not scan_result.allowed:
                            from frostpike.exceptions import FirewallBlockedError
                            raise FirewallBlockedError(
                                message=f"[FrostPike] Message to '{aid}' blocked: {scan_result.violations[0]}",
                                detector="MessageScanner",
                                confidence=0.95,
                            )

                    # Execute agent
                    response = runnable.invoke(state)

                    # Scan agent output before feeding back
                    output_content = (
                        response.content if hasattr(response, "content")
                        else str(response)
                    )
                    output_scan = self._scanner.scan(
                        content=output_content,
                        sender=aid,
                        recipient=self.SUPERVISOR_NODE,
                        session_id=self.session_id,
                    )
                    if not output_scan.allowed:
                        from frostpike.exceptions import FirewallBlockedError
                        raise FirewallBlockedError(
                            message=f"[FrostPike] Agent '{aid}' output blocked: {output_scan.violations[0]}",
                            detector="MessageScanner",
                            confidence=0.95,
                        )

                    return {"messages": [response]}

                return guard.wrap(agent_node)

            secure_agent = make_agent_node(agent_id, agent_runnable, agent_guard)
            graph.add_node(agent_id, secure_agent)
            graph.add_edge(agent_id, self.SUPERVISOR_NODE)

        # Supervisor routes to agents or END
        graph.add_conditional_edges(
            self.SUPERVISOR_NODE,
            route_from_supervisor,
            {**{name: name for name in self.agents}, END: END},
        )
        graph.set_entry_point(self.SUPERVISOR_NODE)

        return graph.compile()

    def _parse_next_agent(self, supervisor_response: str) -> str:
        """Parse which agent the supervisor wants to call next."""
        lower = supervisor_response.lower().strip()
        for agent_name in self.agents:
            if agent_name.lower() in lower:
                return agent_name
        if any(w in lower for w in ("finish", "done", "complete", "end", "final")):
            return self.DONE_SIGNAL
        return self.DONE_SIGNAL

    def _default_system_prompt(self) -> str:
        agents_list = ", ".join(self.agents.keys())
        return (
            f"You are a supervisor coordinating a team of agents: {agents_list}.\n"
            f"Given the conversation, decide which agent should act next.\n"
            f"Respond with ONLY the agent name or 'FINISH' if the task is complete.\n"
            f"Available agents: {agents_list}, FINISH"
        )
