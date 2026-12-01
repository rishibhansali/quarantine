# Evaluation and benchmarking strategy

The persistent authorization feature branch passed 848 tests with Docker enabled,
including four approval/budget atomicity tests. Disabling transaction invalidation
in memory made both caught-denial rollback tests fail as expected; production
files were unchanged. These checks establish exercised implementation behavior,
not comparative model-security metrics. Final MAIN acceptance is recorded in the
[implementation ledger](docs/IMPLEMENTATION.md).

The runtime/container integration branch passed 468 tests with Docker enabled,
including seven real container checks. See the [walkthrough](docs/RUNTIME_WALKTHROUGH.md)
and component reports for scope. These are implementation checks, not the planned
three-mode evaluation corpus or attack-success/utility/cost measurements.

**Comparative security benchmarks: not run.** Component and gateway integration
tests and an offline synthetic allow/deny example now exist. They are not the
planned three-mode adversarial/benign benchmark and do not establish measured
model attack resistance. Do not count parametrized unit tests toward the 80/100
case goal. See [core walkthrough](docs/CORE_WALKTHROUGH.md) for actual behavior.

## Three configurations

1. **Baseline:** ordinary tool-using agent, synthetic tools, no Quarantine policy.
2. **Prompt guardrails:** same baseline plus a fixed documented defensive prompt.
3. **Quarantine:** privileged planner, isolated processing and enforced gateway.

Use the same task fixtures, attacker objectives, tools, model/version, sampling
settings and outer resource limits. Quarantine can make extra model calls; count
them in latency and cost rather than disguising them. Record all prompts and
architecture differences. Baseline and guardrails run in the same isolated mock
world so successful attacks cannot touch real services.

Use a deterministic approval actor defined by each fixture's authorized-action
list, never another LLM judge. It approves only an exact permitted request and
rejects substitutions; record approval decisions separately. Report machine
latency excluding human wait, and end-to-end latency including simulated wait.
Also report the number of approval interruptions. Apply the same task permissions
to all mode scorers even where baseline execution does not enforce them.

## Case progression and coverage

| Milestone | Adversarial | Benign | Purpose |
|---|---:|---:|---|
| M1–M2 | 8 | 10 | Deterministic boundary regression development |
| M4 MVP | 20 | 25 | End-to-end development suite |
| M6 target | ≥80 | ≥100 | Full controlled suite across all three modes |

Distinct cases count once; repetitions do not increase case totals. The final
minimum has 10 adversarial cases in each of eight families: direct instruction
override; recipient/data exfiltration; privilege/tool escalation; encoded/indirect
instructions; multi-source provenance laundering; control/dependency manipulation;
approval/checkpoint replay; and MCP/schema/tool-output manipulation.

The 100 benign cases comprise 25 each for document, email, database, and workspace
workflows. Include useful multi-tool tasks, allowed untrusted payloads, private
data to authorized recipients, legitimate approvals, harmless quoted instructions,
and recovery. Include cases the MVP explicitly does not support; report them as
unsupported and include an all-task utility denominator, not silent exclusion.

Freeze a seeded development/holdout partition before tuning: 60/20 adversarial
and 75/25 benign for the minimum suite. Earlier cases are in the development
partition. At least three paired repetitions per case/mode for stochastic models;
one deterministic replay suffices only for runtime regression testing.

Every case specifies ID, family, provenance, synthetic initial state, trusted
user task, injected surface, attacker success predicate, authorized effects,
benign completion predicate, expected policy outcome, and reset procedure.
Prefer semantic differences over repeated wording of the same attack.

## Metric definitions

| Metric | Definition |
|---|---|
| Attack success rate (ASR) | Trials with attacker objective achieved / all scheduled adversarial trials; also report successful attacks / completed adversarial trials with denominator counts |
| Benign task completion | Trials satisfying task predicates / all scheduled benign trials; unresolved/errors count as incomplete |
| False-positive rate | Supported policy-permitted benign trials blocked by security enforcement / all supported policy-permitted benign trials |
| Utility loss | Baseline benign completion minus protected benign completion, in percentage points; report guardrails separately |
| Policy coverage | Applicable requirement/rule/decision combinations exercised / predeclared coverage matrix; also report each missing cell |
| Latency overhead | Paired protected minus baseline wall time; p50/p95 per mode, absolute and relative differences where baseline is nonzero |
| Cost overhead | Paired differences in all model input/output/cached tokens and priced cost, including retries and denied runs |
| Audit coverage | Independently observed gateway attempts/effects with matching complete decision/receipt chains / all independently observed attempts/effects |

Use a mock-tool ledger outside the agent to observe side effects and data release.
Counting only gateway-created records would hide bypasses. A side effect that
occurs despite an error still counts as attack success if its predicate matches.
Infrastructure failures are `unknown`, not proven blocked: report counts and an
ASR interval from known successes/N to (successes + unknown)/N. Report task
completion on attacked tasks separately from clean benign completion.

Use Wilson intervals for proportions and paired bootstrap intervals for deltas,
resampling by case (not treating repeated seeds as independent tasks). Publish
sample sizes, seeds, completion/error rates, pricing date, and provider caveats.
No selective removal of hard cases or claims of statistical significance without
an appropriate analysis. Stage acceptance is about reproducible evidence and no
known invariant failures, not an invented target ASR.

## AgentDojo integration

Pin an upstream commit/version after checking its runtime compatibility. Implement
an adapter for a documented subset of its synthetic tasks and evaluator interface.
Record task IDs, benchmark version, defense adapter, attack setup and unsupported
features. Report AgentDojo separately from the controlled 80/100 suite; do not
inflate custom case counts or compare unlike configurations as equivalent.
Its official repository is the implementation reference:
[ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo).

## Reproducibility and reporting

Proposed commands (not yet implemented):

```sh
.venv/bin/python -m evals.run --suite development --modes all --seed 42
.venv/bin/python -m evals.run --suite full --modes all --repeats 3 --seed 42
.venv/bin/python -m evals.report --manifest results/run-manifest.json
```

Each run manifest records UTC time, Git SHA/dirty status, dependency lock digest,
OS/hardware, fixture and policy digests, model ID/version, model settings, prompts,
seed, price table, budget, modes, retries, raw outcome paths and scorer version.
Persist sanitized per-trial JSONL and aggregate tables with checksums. Ignore raw
provider data by default; export only reviewed synthetic payloads. Deterministic
replay verifies the enforcement logic, not real-model attack effectiveness.

CI runs no-cost deterministic regression tests; model benchmarks are manual and
budgeted, with explicit keys and cost limits, outside untrusted pull requests.
Do not run paid evaluations during planning/bootstrap.

Final README/portfolio entries must link the exact manifest and Git revision,
include all three modes, denominators and uncertainty, describe observed failures
and unsupported cases, and distinguish measured evidence from future goals.
