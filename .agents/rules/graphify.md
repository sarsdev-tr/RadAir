---
trigger: always_on
description: Consult the graphify knowledge graph at graphify-out/ for codebase and architecture questions.
---

## graphify

This project has a graphify knowledge graph at graphify-out/.

Rules:
- If `graphify-out/graph.json` does not exist on a fresh clone, initialize it locally with `graphify extract . --code-only --cargo`.
- For codebase or architecture questions, when `graphify-out/graph.json` exists, first run `graphify query "<question>"` (CLI) or `query_graph` (MCP) before broad grep or raw file reads. Use `graphify path "<A>" "<B>"` / `shortest_path` for relationships, `graphify explain "<concept>"` / `get_node` for focused concepts, and `graphify affected "<symbol>"` / `affected` for impact tracing. When the answer is under a Markdown heading, `graphify section "<heading>"` / `get_section` returns that section's text, so the .md need not be opened. These return a scoped subgraph, usually much smaller than `GRAPH_REPORT.md` or raw grep output.
- If `graphify-out/wiki/index.md` exists, inspect it instead of reading raw files.
- Read `graphify-out/GRAPH_REPORT.md` only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying, adding, or deleting code files in this session, run `graphify update .` to keep the graph current (AST-only, no API cost). Use `graphify update . --force` after refactors that remove symbols and lower the node count.
