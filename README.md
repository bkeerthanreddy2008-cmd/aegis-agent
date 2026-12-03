# aegis-agent## Inspiration
As developers and enterprises rapidly shift from passive chatbots to autonomous AI agents capable of executing commands, querying databases, and calling external APIs, traditional security and billing controls break down. Standard permissions cannot detect semantic prompt injections hidden inside untrusted data, and cloud billing alarms trigger hours too late—allowing a single compromised or infinitely looping AI agent to exfiltrate API keys/PII or burn massive token budgets within minutes.

## What it does
AegisAgent is a drop-in runtime security firewall, semantic guardrail, and financial circuit-breaker powered by Google Gemini that sits between autonomous AI agents and their external tools/APIs. Every outbound tool call and reasoning step is intercepted and evaluated in milliseconds before execution:

1. Gemini Semantic Intent & PII Firewall: Uses Google Gemini (gemini-2.5-flash) to inspect tool parameters and multi-turn context in real time, blocking prompt-injected actions (such as unauthorized database dumps, malicious shell executions, or outbound webhook data leaks) before they run.
2. Loop & Token-Velocity Circuit-Breaker: Uses sliding-window state hashing to detect recursive reasoning loops and abnormal token-burn velocity, automatically freezing the agent thread when cost or call-rate thresholds are breached.
3. Human-in-the-Loop Quarantine & Live Mission Control: Pauses high-risk actions in a quarantine queue for one-click developer approval while streaming an immutable execution trace, blocked-attack telemetry, and real-time cost savings to a live dashboard.

## How we built it
- AI Guardrail & Intent Engine: Integrated the Google Gemini API (gemini-2.5-flash) with structured JSON outputs for ultra-fast semantic intent classification, prompt-injection detection, and PII leak prevention.
- Runtime Interceptor Proxy: Built a lightweight Python REST proxy that wraps agent tool execution without requiring changes to core agent logic.
- Circuit-Breaker & State Tracker: Implemented sliding-window loop hashing and atomic token-rate counters to trigger instant kill-switch locks when runaway behavior is detected.
- Interactive Mission Control Dashboard: Built a responsive HTML5, CSS3, and JavaScript dashboard featuring real-time audit logs, blocked-threat metrics, and a one-click Rogue Agent Simulator.

## Challenges we ran into
- Balancing deep semantic inspection latency with real-time agent responsiveness, solved by running fast deterministic regex and loop-hash checks first before invoking Gemini API semantic evaluation on high-privilege tool calls.
- Designing sliding-window loop detection that catches semantically identical retry loops even when an agent slightly rephrases arguments.

## Accomplishments that we're proud of
- Building a zero-code-change runtime proxy powered by Google Gemini that stops simulated prompt-injection exfiltration attacks and infinite token-burn loops in real time.
- Creating a live interactive attack simulator directly inside the dashboard so judges and developers can test and verify the circuit-breaker on the spot.

## What's next for AegisAgent
- Native SDK decorators for LangGraph, CrewAI, and Model Context Protocol (MCP) servers.
- Automated security policy generation from historical agent audit logs and team-level RBAC.
