# Using AGENTS.md with a coding agent

This guide is for any AI coding agent that should add pqcscope to a target repository. It does not replace [AGENTS.md](../AGENTS.md). Read that file and follow its numbered steps; this page only covers how to load it and what to ask.

## What the agent should do

1. Read [AGENTS.md](../AGENTS.md) (the copy in this repository, or the raw URL in the prompt below).
2. Add the GitHub Action to the target repo using the copy-paste workflow in section 1 (`radumarias/pqcscope@main`, SARIF + CBOM, SARIF upload, artifact).
3. Install the CLI with `GOPROXY=direct` or `GOPRIVATE` as in section 2, then run `pqcscope version`.
4. Run `pqcscope scan .` as in section 3, and summarize SARIF and/or CycloneDX 1.7 CBOM findings using the field names and triage flow in that section.
5. Use the language coverage in section 4 and the migration mapping in section 5. Do not invent APIs. Do not open a pull request or merge unless the user asked.

## How each agent finds AGENTS.md

- **Claude Code CLI.** Since v2.1.277 it reads a repo-root `AGENTS.md` when there is no `CLAUDE.md`, `.claude/CLAUDE.md`, or `CLAUDE.local.md` in the working directory or above. If one of those exists, it reads only the Claude files. In that case add a one-line `CLAUDE.md` containing `@AGENTS.md`, or tell it to read `AGENTS.md`. ([docs](https://docs.anthropic.com/en/docs/claude-code/memory))
- **Claude.ai Projects.** These do not auto-load `AGENTS.md` from a repo. Upload the file as project knowledge, or paste it into the project's custom instructions. ([docs](https://support.anthropic.com/en/articles/9519177-how-can-i-create-and-manage-projects))
- **Cursor.** Reads `AGENTS.md` at the repo root (and in subdirectories). Project rules in `.cursor/rules` are a separate, optional mechanism. ([docs](https://cursor.com/docs/context/rules))
- **GitHub Copilot coding agent.** Reads `AGENTS.md` (the nearest file in the directory tree wins) and also supports repository-wide `.github/copilot-instructions.md`. ([docs](https://docs.github.com/copilot/customizing-copilot/adding-custom-instructions-for-github-copilot))
- **OpenAI Codex.** Reads `AGENTS.md` natively: a global file under `~/.codex`, then from the project root down to the working directory. ([docs](https://developers.openai.com/codex/guides/agents-md))

If the agent still has not loaded the file, paste the URL in the prompt and tell it to read that first.

## Example prompt

Until this branch is merged to `main`, point at `docs/agents-md` (not `main`):

```
Read https://github.com/radumarias/pqcscope/blob/docs/agents-md/AGENTS.md and add the pqcscope GitHub Action to the radumarias/robsidian repo following its steps, then run a local scan and summarize findings.
```

After a merge, use `https://github.com/radumarias/pqcscope/blob/main/AGENTS.md` instead.
