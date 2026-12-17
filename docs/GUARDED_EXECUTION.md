# Guarded execution and proof limits

Use the [getting-started guide](GETTING_STARTED.md) for a runnable integration.
The examples below use the imports supported by the published 0.2.0 release.
A source installation also exposes the public API under `warrantkit`.

## How it fits with what you already run

| Tool | What it answers | Where WarrantKit adds |
|---|---|---|
| IAM and secrets managers | Who may hold which credential | Ties an agent's authority to the current runtime state, so containment invalidates it |
| Policy engines (OPA, Cedar) | Is this request allowed by policy | Binds the decision to a signed, epoch-fenced Warrant checked at execution time |
| Guardrails and prompt filters | Is this input or output risky | A deterministic boundary that does not depend on the model behaving |
| Sandboxes and cgroups | Can this process be isolated or killed | Coordinates authority with enforcement via [AgentContainment](https://github.com/Therealdk8890/AgentContainment) |
| Tracing (LangSmith, Langfuse, OpenTelemetry) | What happened | Separately verifiable evidence of what was authorized and refused |

## Install version 0.2.0

Install the versioned package with Python 3.11 or newer:

```bash
python -m pip install --upgrade warrantkit==0.2.0
warrantkit demo
```

The optional framework adapters are installed separately when needed:

```bash
python -m pip install "warrantkit[langchain]"
python -m pip install "warrantkit[crewai]"
python -m pip install "warrantkit[openai-agents]"
python -m pip install "warrantkit[mcp]"  # synchronous Python handlers on raw MCP servers
```

The portable `warrantkit demo` is a simulated lifecycle demonstration, not proof of kernel-level process containment. For the strongest containment claim, use the environment-gated Linux cgroup-v2 proof in the [Linux guide](REAL_KILL_DEMO.md).

## Which proof should I run?

1. Run `warrantkit demo` to see a Warrant rejected after the epoch changes.
2. Run the [framework example](GETTING_STARTED.md) to check a protected tool
   before and after containment.
3. Follow the [Linux host guide](REAL_KILL_DEMO.md) to test process termination
   and cgroup state on an isolated host with suitable privileges.

Each proof has a narrower claim than a full production deployment. Preserve real-kill artifacts with the exact source revision and host details. The default demo signing key supports integrity checks only; authenticated incident evidence requires an operator-controlled Ed25519 key and a public key provisioned independently of the evidence bundle. See the [real-kill guide](REAL_KILL_DEMO.md#trust-boundary-and-interpretation) and [trust-anchor operations](INCIDENT_TRUST_ANCHOR_OPERATIONS.md).

## Public guarded-execution API (0.2.0)

Version 0.2.0 provides `BoundGuardedExecution` for trusted,
synchronous Python integrations that need one Warrant-aware execution
boundary without importing private framework-adapter functions. This API
was introduced after 0.1.6.

```python
from agentcontain import BoundGuardedExecution
from agent_containment.models import Action

bound = BoundGuardedExecution(admission, gateway, warrant_verifier=verifier)
result = bound.execute(
    Action(agent_id=admission.identity.agent_id, action_id="my-action",
           operation="write_record", resource="example"),
    lambda action: perform_authorized_write(action),
)
```

The binding captures the accepted admission and checks signed Warrant,
current runtime epoch, expiry, revocation, subject/policy, and the action's
**operation capability**, twice: before gateway policy and within the
controller-owned lease-guarded executor callback. Missing authority,
gateway denial, and runtime state changes fail closed.

The LangChain tool, LangChain middleware, CrewAI, OpenAI Agents, and MCP
synchronous wrappers also verify signed Warrant authority a second time inside
their lease-guarded executor callbacks, after gateway policy evaluation. This
closes preflight expiry/revocation check/use gaps for those wrapped paths.

This protects only actions actually routed through the trusted gateway.
The Python object is **not** a host isolation boundary; the agent must not
hold alternate credentials or an unrestricted route to protected downstream
side effects. The API is synchronous only and does not promise to interrupt
a side effect already in progress.

**AgentContainment compatibility boundary.** WarrantKit's current CI/proof
submodule is pinned to a runtime that invokes callbacks under the lifecycle lock.
A newer AgentContainment source revision uses atomic *admission*, then invokes
callbacks without holding that lock. It can fence new work promptly while an
already-admitted callback is in flight. WarrantKit's final in-callback Warrant
check is not an atomic external-side-effect commit in that design: a later
containment transition cannot retract a previously admitted callback or cancel
a downstream operation. Keep agent-owned credentials out of the agent process,
enforce revocation/cancellation at the downstream boundary, and do not claim
that no effects can complete after a fence. The dedicated newer-runtime CI job
covers new-admission rejection and in-flight behavior using an immutable source
revision. This compatibility check does not replace a separate production
enforcement or release-security review.
For the in-flight effect outcome matrix, failure behavior, and remaining
remote-side-effect limitations, see [in-flight external enforcement](INFLIGHT_EXTERNAL_ENFORCEMENT.md).

## Agent integration

The LangChain adapter protects a tool by admitting an execution under a policy, wrapping the tool with the admission and gateway, and then containing the execution when needed. This abbreviated example shows the shape; see the [complete runnable integration](INTEGRATIONS_AND_PROOFS.md#langchain-integration) for imports, signer setup, and trusted-key configuration.

```python
admission = admit(policy, agent_id="payments-agent", engine=engine,
                  runtime_id=engine.runtime_id, warrant_signer=signer)
gateway = ActionGateway(PolicyEngine(), engine.controller)
protected_refund = wrap_langchain_tool(
    payments_refund, admission, gateway, warrant_verifier=verifier
)
agent = create_agent(model, tools=[protected_refund])
# When a security event requires stopping this execution:
contain(admission)
```

For a reproducible, opt-in check of local revocation and crash/restart
behavior, see the [revocation qualification suite](../qualification/revocation/README.md).
It tests disposable same-host reference scenarios, not production containment
or remote writer enforcement.

Use a deployment-managed signing key and independently provisioned Ed25519 public-key anchor in production. Do not place the private key or unrestricted downstream credentials in the agent process.

## Critical deployment boundary: credentials

> **If the agent holds its own unrestricted API key or other credential that can perform a protected side effect directly, the gateway is advisory.** Keep downstream credentials behind the trusted gateway/controller or ensure the downstream service independently enforces the same authorization. WarrantKit cannot block a path that bypasses its enforcement boundary.

## Why the Warrant and lease are separate

This is a deliberate two-check design in the current implementation, not an accidental claim that the objects are interchangeable:

- The framework adapter verifies the signed Warrant against current execution identity, policy binding, capabilities, and runtime epoch.
- The adapter then routes the action through AgentContainment's ActionGateway.
- ActionGateway's final runtime enforcement uses controller-owned execution leases; it does not consume the serialized Warrant as a bearer credential.

The checks protect different boundaries: the Warrant check rejects stale authority before the tool handler reaches the gateway, and the gateway lease check is the final side-effect enforcement point. Keeping lease issuance and validation under controller ownership prevents a caller-constructed lease from authorizing gateway effects. The framework proof tests the combined path and confirms that the second side effect is not reached.

**Roadmap status:** direct gateway consumption of a Warrant, or cryptographically deriving a gateway lease from a Warrant, is not implemented today. It should be treated as an architectural change requiring a clear threat-model benefit and regression proofs—not as a feature users can assume exists. See the [AgentContainment security contract](https://github.com/Therealdk8890/AgentContainment/blob/main/docs/SECURITY_CONTRACT.md).

## What WarrantKit means by authority and evidence

- **Warrant:** a typed authority contract bound to policy identity and digest, execution identity, runtime identity and epoch, validity, capabilities, and evidence requirements. The v1 schema retains a `constraints` field for compatibility, but non-empty constraints are unsupported: issuance rejects them and verification fails closed. Do not rely on constraints to limit action arguments or resources.
- **Evidence:** what a component observed or produced.
- **Verification:** whether specified checks succeeded.
- **Receipt:** a record of evidence and its stated authentication status.

**Evidence never grants authority. Verified does not mean an external claim is true.** Ed25519 signatures authenticate a payload relative to a separately trusted public key; they do not attest that every claim is true or that the host/kernel is uncompromised.

### Which cryptographic mechanism protects which artifact?

- **Signed Warrants:** Ed25519. Protected framework adapters verify the Warrant against a deployment-configured trusted public key before the protected tool handler runs. The private signing key must remain outside the agent process.
- **Full incident-bundle receipt:** Ed25519. The verifier reports `AUTHENTICATED` only when the signature validates against an independently provisioned operator public key. Verification with only the key embedded in the bundle is `INTEGRITY_ONLY` and does not authenticate the producer.
- **Short `tools/real_kill_demo.py` runtime receipt:** HMAC shared-secret authentication. It detects tampering and authenticates possession of the shared secret; it is not asymmetric signing or non-repudiable attestation.
- **Portable runtime evidence:** structural/integrity verification is a separate check from producer authentication. Do not treat a passing integrity check as proof of who produced the evidence.

See [Security Overview](SECURITY_OVERVIEW.md#cryptographic-mechanisms-do-not-conflate-them), [real-kill trust boundaries](REAL_KILL_DEMO.md#trust-boundary-and-interpretation), and [trust-anchor operations](INCIDENT_TRUST_ANCHOR_OPERATIONS.md).

## Epoch fencing is not expiry

Epoch fencing invalidates every retained Warrant tied to an older runtime generation when the controller advances the epoch. This is a known fencing-token pattern, not a claim that epoch checks are unique to WarrantKit.

- **Epoch fencing:** coarse-grained invalidation of all authority tied to a prior runtime generation.
- **Per-Warrant revocation:** tracks individual credentials and requires revocation state to be available and checked.
- **Expiry:** bounds validity by time. It is a separate defense, not a substitute for epoch checks or revocation.

Advancing an epoch also invalidates legitimate Warrants from the prior generation; affected work must receive fresh authority under the new runtime state. See [Martin Kleppmann's explanation of fencing tokens](https://martin.kleppmann.com/2016/02/08/how-to-do-distributed-locking.html).

## Further reading

- [Security overview for evaluators](SECURITY_OVERVIEW.md)
- [Kubernetes deployment considerations and limitations](KUBERNETES_DEPLOYMENT.md)
- [External proof package: reproduce, inspect, and verify WarrantKit evidence](EXTERNAL_PROOF_PACKAGE.md)
- [Incident bundle API and trust model](INCIDENT_BUNDLE_API.md)
- [Raw MCP server integration and limitations](MCP_SERVER_INTEGRATION.md)
- [Design-partner program](DESIGN_PARTNER_PROGRAM.md)
- [Design-partner validation guide](DESIGN_PARTNER_VALIDATION.md)
- [Design-partner pilot](DESIGN_PARTNER_PILOT.md)
- [Threat model](THREAT_MODEL.md)
- [Real-kill demo requirements and evidence interpretation](REAL_KILL_DEMO.md)
- [Trust-anchor operations](INCIDENT_TRUST_ANCHOR_OPERATIONS.md)
- [Implementation status: CI-tested versus planned](INTEGRATIONS_AND_PROOFS.md#implementation-status)
- [Extended integrations, evidence, and proof documentation](INTEGRATIONS_AND_PROOFS.md)
