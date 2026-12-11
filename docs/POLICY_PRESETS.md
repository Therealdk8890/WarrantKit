# Starter policy presets

Pick a preset instead of writing your first policy from scratch. Presets are
explicit choices, not defaults. They use WarrantKit's regular `Policy` model
and exact operation names:

| Preset | Registered capabilities | Start here when… |
| --- | --- | --- |
| `read-only` | `read_snapshot` | The agent should retrieve a known snapshot and produce no guarded writes. |
| `draft-report` | `read_snapshot`, `write_draft_report` | The agent should also create a draft in an application-controlled destination. |

## List, inspect, and try

From a checkout containing this feature:

```sh
python -m pip install '.[attestation]'
warrantkit presets
warrantkit presets read-only
python examples/policy_presets/run_preset.py read-only
python examples/policy_presets/run_preset.py draft-report
```

The example uses a temporary directory, no credentials or LLM, and a local
demo signing key. Both runs read the synthetic snapshot. The first denies the
report write and creates no report; the second allows it and creates exactly the
fixed demo report. The example cleans up its files automatically.

## Add a preset to your integration

```python
from agentcontain import load_policy_preset

policy = load_policy_preset("read-only")
# Pass policy to your normal admit(...) setup and register the guarded tool.
```

Use the signer, verifier, admission and controller-owned gateway setup from
the [integration guide](GETTING_STARTED.md). Bind an operation name to the actual
trusted tool; don't let the caller choose which operation name a handler
presents. For example, use `write_draft_report` for a tool whose code owns one
draft destination, not as another name for a generic shell or file writer.
If your own IDs differ, copy the capability list into a normal versioned
`Policy` with your exact IDs.

These presets limit capabilities only when calls go through the authorized
boundary. The names do not configure filesystem or egress controls. An empty
`allowed_egress` here is not proof of blocked network access. The fixed output
path is enforced by the demo's callback, not by WarrantKit; in an application,
validate inputs, keep sensitive credentials outside the agent, and use a
separate runtime isolation layer where needed. The demo is not a sandbox or a
production security qualification.
