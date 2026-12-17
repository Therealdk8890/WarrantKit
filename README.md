# WarrantKit

[![WarrantKit CI](https://github.com/Therealdk8890/WarrantKit/actions/workflows/ci.yml/badge.svg)](https://github.com/Therealdk8890/WarrantKit/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/warrantkit)](https://pypi.org/project/warrantkit/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://pypi.org/project/warrantkit/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Stop a refund agent from using revoked permissions.**

The agent issues a $25 refund. You revoke its permission. When it tries
to refund $500 with the same signed Warrant, the guard rejects the call
before the refund function runs.

**Version: [`warrantkit 0.2.0`](https://github.com/Therealdk8890/WarrantKit/releases/tag/v0.2.0)** · [PyPI package](https://pypi.org/project/warrantkit/)

## Try it in 60 seconds

Use Python 3.11 or newer. The local demo needs no model, API key or root access.

```bash
python -m pip install warrantkit==0.2.0
warrantkit demo
```

The first check accepts the Warrant. Containment advances the runtime epoch
from 0 to 1, so replaying the old Warrant fails.

## Run the refund example

Install the signing extra and download the [example](examples/kill_switch_refund_agent/refund_agent.py).
The example simulates refunds in memory.

```bash
python -m pip install "warrantkit[attestation]==0.2.0"
curl -fSLO https://raw.githubusercontent.com/Therealdk8890/WarrantKit/f7a32be2778dc89fcdcd62750b79282715eaf13c/examples/kill_switch_refund_agent/refund_agent.py
python refund_agent.py
```

```text
before containment: refunded $25
contained: complete=True, runtime epoch now 1
after containment: DENIED - runtime execution lease unavailable
refunds actually issued: [25]
```

## What this proves

The guard blocks new calls through the protected tool. Work already in
progress can still finish. Keep credentials outside the agent so it cannot
bypass the guard. The local demo runs in one process. Process termination
requires a separate [Linux proof](docs/REAL_KILL_DEMO.md).

## Use it in Python

From a source checkout, install with `python -m pip install .` and use
`from warrantkit import Policy, admit, contain`. The published 0.2.0 release
uses `from agentcontain import Policy, admit, contain`, which still works here.
[AgentContainment](https://github.com/Therealdk8890/AgentContainment) is the
runtime dependency and imports as `agent_containment`.

- [Integrate a tool](docs/GETTING_STARTED.md) or [choose a starter policy](docs/POLICY_PRESETS.md)
- [Guarded execution and proof limits](docs/GUARDED_EXECUTION.md)
- [Security and evidence](docs/SECURITY_OVERVIEW.md) · [Commercial scope](docs/NOBODYSYSTEMS.md)
- [Contribute and run tests](CONTRIBUTING.md) · [Apache-2.0](LICENSE)

Copyright 2026 Daniel Paul Kissel
