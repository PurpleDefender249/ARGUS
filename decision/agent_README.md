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
## Observed: free-tier rate limiting under realistic test load
During Phase 8 testing, Gemini's free tier (20 requests/day for
gemini-2.5-flash) was exhausted mid-test, since nearly every distinct
Wazuh/Suricata signature counted as "novel" on first sight. All 429
RESOURCE_EXHAUSTED responses were handled gracefully - the agent's
try/except correctly defaulted to "Insufficient Context" with no crash
or corrective event, demonstrating the fail-safe design works under real
API failure, not just in theory. Mitigated by (1) excluding well-
understood routine signatures from the novelty trigger entirely, and
(2) adding a self-imposed daily call budget inside the agent, keeping
total usage safely under the free tier even without relying on the
provider's own error response. This is a concrete, measured
demonstration of Section 4.11's "keep this affordable" design goal
under real usage.
## Observed: model deprecation mid-project (Groq)
The originally configured model (llama-3.3-70b-versatile) was deprecated
by Groq (announced 2026-06-17) and returned a hard 404 model_not_found on
every call. All surrounding fail-safe logic (try/except in investigate(),
"Insufficient Context" default) handled this correctly with zero impact
on the rest of the pipeline - escalation, HITL gating, forensic capture,
and verification-gated recovery all continued to function normally with
the agent simply contributing no corrective events. Migrated to
openai/gpt-oss-120b per Groq's official deprecation guidance. This is a
second real instance (after Gemini's free-tier quota) of the "vendor
churn is a real operational risk for a bounded external-API dependency"
finding relevant to Section 7's production-readiness discussion.
## Observed: Groq gpt-oss-120b spurious "json" tool call
Occasionally emits its final verdict as a tool call named "json" rather
than plain text, even though no such tool is defined - a known behavior
with this model family. Originally caught safely by the generic exception
handler (fail-closed to Insufficient Context); now explicitly recovered
by parsing the arguments of any tool call named "json" directly, so a
genuinely good verdict isn't discarded due to a formatting quirk.
## Phase 8 final verification (complete)
Full HITL behavior matrix proven with real logs:
- Timeout path: approval requested, no human response, correctly proceeds
  fail-closed after the timeout window (confirmed in earlier test run).
- Approval path: approval requested, human submits POST .../decide within
  the window, correctly proceeds immediately rather than waiting out the
  full timeout (this run, approval 1baa1140).
Agent verdicts confirmed across all three categories with real reasoning
tied to actual context (watchlist matches, recent event correlation,
missing-context caution) - Confirmed Attack, Suspected False Positive,
and Insufficient Context all observed with corrective events (or
deliberate non-events for Insufficient Context) correctly feeding the
deterministic Threat Index formula. HITL_TIMEOUT_SECONDS reverted to its
designed value (30s) after testing with an extended window (90s) for
manual-approval reliability.

## Observed: overbroad legacy test rules + unbounded tool payload under real load
Introducing real multi-asset traffic (Nmap scan, Juice Shop HTTP traffic)
exposed two compounding issues absent in single-asset testing: (1) two
Phase 8 test rules using unqualified "tcp any any -> $HOME_NET any"
became massively overbroad once HOME_NET expanded to include the
container subnet, generating near-continuous false novelty triggers;
(2) get_recent_related_events had no cap, and during the resulting
event burst produced a tool-result payload large enough to trigger a
413 "request too large" error from the model provider. Both fixed:
removed the overbroad rules, capped tool output to the 8 most recent
events, added Suricata's own protocol-anomaly event category to the
routine-signature exclusion list, and serialized agent investigations
with a lock to stay under per-minute token limits. This is a concrete
demonstration of why single-asset testing is insufficient validation -
multi-asset, realistic traffic volume surfaced real scaling issues that
narrower testing never would have.
