"""Where coding agents read what they obey: a table, and nothing else.

Checked against the vendor docs on 2026-12-23. A path that does not exist costs
one lookup. Three roles decide what a change can mean:

- `settings`: one file that the sensor can parse, or that holds hooks, MCP
  servers or permissions.
- `instructions`: one text file that an agent reads as orders.
- `trees`: folders of commands, sub-agents, rules, hooks and extensions. Every
  file in them is watched.
- `skills`: a glob whose every match is one skill folder.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Paths:
    settings: tuple[str, ...] = ()
    instructions: tuple[str, ...] = ()
    trees: tuple[str, ...] = ()
    skills: tuple[str, ...] = ()


def _under(root: str, names: str) -> tuple[str, ...]:
    return tuple(f"{root}/{name}" for name in names.split())


ANY = "any agent"  # read by more than one agent, so it is no agent's own file
_EDITORS = ("Code", "Code - Insiders", "VSCodium")

# Relative to a home folder.
HOME: dict[str, Paths] = {
    ANY: Paths(
        settings=(".mcp.json",),
        instructions=("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".agents/AGENTS.md"),
        trees=(".agents/plugins",),
        skills=(".agents/skills/*", ".config/agents/skills/*"),
    ),
    "Claude Code": Paths(
        settings=(".claude.json", *_under(".claude", "settings.json settings.local.json"),
                  *_under(".claude/plugins", "installed_plugins.json known_marketplaces.json "
                          "cache/*/*/*/hooks/hooks.json cache/*/*/*/.mcp.json "
                          "cache/*/*/*/.claude-plugin/plugin.json")),
        instructions=(".claude/CLAUDE.md",),
        trees=_under(".claude", "agents commands hooks rules output-styles workflows"),
        skills=(".claude/skills/*",),
    ),
    "Codex": Paths(
        settings=_under(".codex", "config.toml *.config.toml hooks.json"),
        instructions=_under(".codex", "AGENTS.md AGENTS.override.md"),
        trees=_under(".codex", "agents hooks prompts rules"),
        skills=(".codex/skills/*",),
    ),
    "Gemini CLI": Paths(
        settings=_under(".gemini", "settings.json trustedFolders.json "
                        "extensions/*/gemini-extension.json extensions/*/hooks/hooks.json"),
        instructions=(".gemini/GEMINI.md", ".gemini/extensions/*/GEMINI.md"),
        trees=_under(".gemini", "agents commands hooks policies"),
        skills=(".gemini/skills/*", ".gemini/extensions/*/skills/*"),
    ),
    "Cursor": Paths(
        settings=_under(".cursor", "mcp.json hooks.json cli-config.json"),
        trees=_under(".cursor", "agents commands hooks rules plugins/local"),
        skills=(".cursor/skills/*",),
    ),
    "OpenCode": Paths(
        settings=_under(".config/opencode", "opencode.json opencode.jsonc config.json"),
        instructions=(".config/opencode/AGENTS.md",),
        trees=_under(".config/opencode", "agent agents command commands mode modes plugin plugins tool tools"),
        skills=(".config/opencode/skills/*", ".config/opencode/skill/*"),
    ),
    "Pi": Paths(
        settings=_under(".pi/agent", "settings.json mcp.json trust.json models.json"),
        instructions=_under(".pi/agent", "AGENTS.md CLAUDE.md SYSTEM.md APPEND_SYSTEM.md"),
        trees=_under(".pi/agent", "extensions prompts"),
        skills=(".pi/agent/skills/*",),
    ),
    "Windsurf": Paths(
        settings=(*_under(".codeium/windsurf", "mcp_config.json hooks.json"),
                  *_under(".config/devin", "config.json mcp_config.json")),
        instructions=(".codeium/windsurf/memories/global_rules.md", ".devin/global_rules.md"),
        trees=(".devin/rules",),
        skills=(".codeium/windsurf/skills/*", ".config/devin/skills/*"),
    ),
    "VS Code": Paths(
        settings=tuple(f".config/{editor}/User/{name}" for editor in _EDITORS for name in
                       ("settings.json", "mcp.json", "profiles/*/settings.json", "profiles/*/mcp.json")),
        trees=tuple(f".config/{editor}/User/prompts" for editor in _EDITORS),
    ),
    "Copilot": Paths(
        settings=_under(".copilot", "settings.json config.json mcp-config.json lsp-config.json "
                        "permissions-config.json providers.json"),
        instructions=(".copilot/copilot-instructions.md",),
        trees=_under(".copilot", "agents extensions hooks instructions"),
        skills=(".copilot/skills/*",),
    ),
    "Zed": Paths(
        settings=(".config/zed/settings.json", ".config/zed/tasks.json"),
        instructions=(".config/zed/AGENTS.md",),
    ),
    "Goose": Paths(
        settings=_under(".config/goose", "config.yaml permission.yaml"),
        instructions=(".config/goose/.goosehints",),
        trees=(".config/goose/recipes",),
        skills=(".config/goose/skills/*",),
    ),
    "OpenClaw": Paths(
        settings=(".openclaw/openclaw.json", ".config/openclaw/config.toml", ".config/openclaw/config.json"),
        instructions=_under(".openclaw/workspace", "AGENTS.md SOUL.md TOOLS.md HEARTBEAT.md"),
        skills=(".openclaw/skills/*", ".openclaw/workspace/skills/*", ".config/openclaw/skills/*"),
    ),
    "Qwen Code": Paths(settings=(".qwen/settings.json",), instructions=(".qwen/QWEN.md",),
                       trees=_under(".qwen", "agents commands"), skills=(".qwen/skills/*",)),
    "Kiro": Paths(settings=_under(".kiro/settings", "mcp.json permissions.yaml sandbox.json cli.json"),
                  trees=_under(".kiro", "agents hooks steering workflows"), skills=(".kiro/skills/*",)),
    "Crush": Paths(settings=_under(".config/crush", "crush.json crushrc"),
                   skills=(".config/crush/skills/*",)),
    "Factory": Paths(settings=_under(".factory", "settings.json settings.local.json")),
    "Continue": Paths(settings=(".continue/config.yaml",)),
    "Cline": Paths(trees=(".cline/rules",)),
    "Roo Code": Paths(trees=(".roo/rules",)),
}

# Relative to a project folder.
PROJECT: dict[str, Paths] = {
    ANY: Paths(settings=(".mcp.json",),
               instructions=("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".rules"),
               skills=(".agents/skills/*",)),
    "Claude Code": Paths(
        settings=_under(".claude", "settings.json settings.local.json"),
        instructions=("CLAUDE.local.md", ".claude/CLAUDE.md"),
        trees=_under(".claude", "agents commands hooks rules output-styles workflows"),
        skills=(".claude/skills/*",)),
    "Codex": Paths(settings=_under(".codex", "config.toml hooks.json"),
                   instructions=("AGENTS.override.md",),
                   trees=_under(".codex", "agents hooks rules"), skills=(".codex/skills/*",)),
    "Gemini CLI": Paths(settings=(".gemini/settings.json",),
                        trees=_under(".gemini", "agents commands hooks policies"),
                        skills=(".gemini/skills/*",)),
    "Cursor": Paths(settings=_under(".cursor", "mcp.json hooks.json cli.json"),
                    instructions=(".cursorrules",),
                    trees=_under(".cursor", "agents commands hooks rules"), skills=(".cursor/skills/*",)),
    "OpenCode": Paths(settings=("opencode.json", "opencode.jsonc", ".opencode/opencode.json",
                                ".opencode/opencode.jsonc"),
                      trees=_under(".opencode", "agent agents command commands mode modes plugin plugins "
                                   "tool tools"),
                      skills=(".opencode/skills/*", ".opencode/skill/*")),
    "Pi": Paths(settings=(".pi/settings.json", ".pi/mcp.json"),
                instructions=(".pi/SYSTEM.md", ".pi/APPEND_SYSTEM.md"),
                trees=(".pi/extensions", ".pi/prompts"), skills=(".pi/skills/*",)),
    "Windsurf": Paths(settings=(".windsurf/hooks.json", *_under(".devin", "config.json config.local.json "
                                "hooks.v1.json mcp_config.json mcp_config.local.json")),
                      instructions=(".windsurfrules", ".windsurf/global_rules.md", ".devin/global_rules.md"),
                      trees=(".windsurf/rules", ".windsurf/workflows", ".devin/rules"),
                      skills=(".windsurf/skills/*", ".devin/skills/*")),
    "VS Code": Paths(settings=_under(".vscode", "settings.json mcp.json tasks.json")),
    "Copilot": Paths(settings=_under(".github", "mcp.json copilot/settings.json copilot/settings.local.json"),
                     instructions=(".github/copilot-instructions.md",),
                     trees=_under(".github", "agents hooks instructions prompts"),
                     skills=(".github/skills/*",)),
    "Zed": Paths(settings=(".zed/settings.json", ".zed/tasks.json")),
    "Goose": Paths(instructions=(".goosehints",), skills=(".goose/skills/*",)),
    "Qwen Code": Paths(settings=(".qwen/settings.json",), instructions=("QWEN.md",),
                       trees=(".qwen/agents", ".qwen/commands"), skills=(".qwen/skills/*",)),
    "Kiro": Paths(settings=(".kiro/settings/mcp.json", ".kiro/settings/sandbox.json"),
                  trees=_under(".kiro", "agents hooks steering workflows"), skills=(".kiro/skills/*",)),
    "Crush": Paths(settings=("crush.json", ".crush.json", "crushrc", ".crushrc")),
    "Factory": Paths(settings=(".factory/settings.json", ".factory/settings.local.json")),
    "Cline": Paths(instructions=(".clinerules",), trees=(".clinerules", ".cline/rules")),
    "Roo Code": Paths(instructions=(".roorules",), trees=(".roo/rules",)),
}

# Relative to /etc. A file here binds every user of the machine.
SYSTEM: dict[str, Paths] = {
    "Claude Code": Paths(settings=_under("claude-code", "managed-settings.json managed-mcp.json "
                                         "managed-settings.d/*.json"),
                         instructions=("claude-code/CLAUDE.md",)),
    "Codex": Paths(settings=_under("codex", "config.toml requirements.toml managed_config.toml hooks.json"),
                   trees=("codex/rules",), skills=("codex/skills/*",)),
    "Gemini CLI": Paths(settings=_under("gemini-cli", "settings.json system-defaults.json"),
                        trees=("gemini-cli/policies",)),
    "Cursor": Paths(settings=("cursor/hooks.json",)),
    "OpenCode": Paths(settings=("opencode/opencode.json", "opencode/opencode.jsonc")),
    "Qwen Code": Paths(settings=_under("qwen-code", "settings.json system-defaults.json")),
    "Crush": Paths(settings=("crush/crush.json",)),
}

# Folders in a home whose direct children are projects.
PROJECT_ROOTS = ("projects/*", "src/*", "code/*", "dev/*", "repos/*", "git/*", "workspace/*")

# Files in which an agent lists the projects a person opened with it.
PROJECT_RECORDS = (".claude.json", ".codex/config.toml", ".pi/agent/trust.json", ".gemini/trustedFolders.json")
