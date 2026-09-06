# API PEP - OPA + Envoy (Phase 9b)

Envoy (port 10080) fronts web-frontend, using ext_authz (gRPC, V3) to
call OPA (port 8181/9191) on every request. OPA's policy (policy.rego)
implements Section 4.6's CPL 4/5 (unrestricted) and CPL 3 (read-only,
GET-only) rows; CPL <=2 falls through to default deny. PDP pushes CPL
changes to OPA's data API automatically (PUT /v1/data/cpl/<asset_id>)
as part of the existing enforcement loop - no separate polling needed.
failure_mode_allow is explicitly false: if Envoy can't reach OPA, it
fails closed, consistent with every other fail-closed decision in this
project.

Scope decision: Keycloak deferred (see Section 7 gap analysis) - full
IAM setup (realms, clients, token issuance) is a substantial addition
on top of an already large running stack, for limited additional
demonstration value beyond what OPA+Envoy already proves.

Known limitation, deliberately surfaced rather than hidden: direct
access to web-frontend on port 8080 bypasses Envoy/OPA entirely, since
that path was never routed through the proxy. This is realistic and
worth stating plainly: a PEP only protects the paths that actually go
through it - a genuine production consideration, not a testbed
shortcut, and documented as such in Section 7.
