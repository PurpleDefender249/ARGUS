# Investigation & Scoring Assistant (Phase 8)

Single bounded agent (app/agent.py), invoked only on genuinely novel
signatures per asset (tracked via app/ingestion.py's _seen_signatures).
Read-only tools only (app/agent_tools.py): asset classification, recent
related events, local watchlist check. Capped at 4 reasoning steps.
Returns one of three verdicts (Confirmed Attack / Suspected False
Positive / Insufficient Context) + suggested S_i/C_i, fed back into the
same deterministic Threat Index formula as any other event - the agent
never calls a PEP or issues enforcement directives.

HITL gate: any CPL<=2 transition now requests approval via
/pending-approvals (30s window). Human approval or timeout both result
in containment proceeding (fail-closed) - the gate provides visibility
and an audit trail, not veto power, per the project's scope decision.

Requires ANTHROPIC_API_KEY in decision/.env (gitignored). Run PDP with
`sudo -E` to preserve the environment variable under sudo.
