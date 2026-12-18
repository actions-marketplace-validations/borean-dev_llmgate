# LLMGate

> Audit LLM system prompts and agent tools in CI against OWASP LLM Top 10 injection and PII risks.

**Live Browser Tool, Rule Docs & Hosted Team Workspaces:** [https://llmgate.borean.dev](https://llmgate.borean.dev)

## Quick Start (CLI)

```bash
bun run src/cli.ts --help
```

## GitHub Action

```yaml
- uses: borean-dev/llmgate@v1
```

## Model Context Protocol (MCP) Server

Run natively over stdio under Node (`node` via the `.mcpb` Desktop Extension in Releases) or `bun run src/mcp.ts`:

- `audit_llm_prompt_config`
- `harden_prompt_template`

## Zero Dependencies

Pure TypeScript engine and MCP stdio server — zero runtime npm dependencies.

## License

MIT — © 2026 [Borea](https://borean.dev)
