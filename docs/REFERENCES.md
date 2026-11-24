# Primary references and prior art

Reviewed during planning on 2026-11-24. Links are reading references, not pinned
dependencies. Recheck exact APIs and versions at implementation time.

- [Defeating Prompt Injections by Design (CaMeL)](https://arxiv.org/abs/2503.18813)
  and [official implementation](https://github.com/google-research/camel-prompt-injection).
  Inspiration for separating control/data flow and capability-based mediation.
  Quarantine proposes a smaller fixed DAG and does not inherit the paper's results
  or proof claims. No upstream code is copied by this scaffold.
- [AgentDojo official repository](https://github.com/ethz-spylab/agentdojo) and
  [paper](https://arxiv.org/abs/2406.13352). Reference for external task/attack
  evaluation; pin the exact benchmark before comparisons.
- [MCP security best practices, 2025-11-25](https://modelcontextprotocol.io/docs/2025-11-25/tutorials/security/security_best_practices).
  Review token handling, confused deputy, SSRF, and session risks. This versioned
  reference is not a claim to target the latest protocol; choose and test a
  specific supported version with the future adapter.
- [LangGraph persistence](https://docs.langchain.com/oss/python/langgraph/persistence).
  Checkpoint integration reference; security metadata preservation is Quarantine's
  own requirement and must be tested separately.
- [Python Packaging User Guide](https://packaging.python.org/en/latest/tutorials/packaging-projects/).
  Reference for project metadata, source layout and distribution builds.

Additional concept and framework readings are in [LEARNING.md](LEARNING.md).
