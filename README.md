# agent-skill-auditor

Read-only, fail-closed static security auditor for AI agent skills (`SKILL.md`, `skills.sh`, and GitHub repositories).

Designed to help developers inspect untrusted skills **before** installing or letting coding agents execute anything inside them — built in response to real-world agent supply-chain attacks such as **LeaderboardCoup** (`skills.sh`, Dec 2026) and **ClawHavoc** (ClawHub/OpenClaw, early 2026).

- **Pure Python 3.12+ standard library** (zero external dependencies, zero `node_modules/`, zero binaries)
- **Strictly read-only & zero execution** during audit
- **Fail-closed coverage ledger** (`read_errors > 0` or escaping symlinks force `INCOMPLETE`, never silent pass)
- **Safe Git quarantine fetcher** (minimal Git env, disables hooks/`fsmonitor`/symlinks/submodules/LFS, `git ls-tree -r -z -l` + chunked `git cat-file --batch` immune to `export-ignore` and pipe deadlocks, case-collision check, per-file SHA-256 manifest verified by `--provenance`)
- **Multilingual & anti-obfuscation checks** (15 languages + Unicode script profiling + homoglyphs + bidi/Trojan Source + Unicode Tags + leetspeak + safe in-memory Base64/Hex/gated-ROT13 decode & rescan)

> **Honest Scope & Limitations:** This is a **static preflight auditor**, NOT a replacement for an OS antivirus/EDR (like Microsoft Defender or CrowdStrike). A `CLEAN_STATIC` result does **not** mean "100% safe" — it only means static checks found no matching risk signals. Always combine static scanning with careful manual/read-only review and keep auto-approve disabled for unfamiliar repositories.

---

## Repository Structure

```text
agent-skill-auditor/
├── SKILL.md                         # Agent skill definition (Rule #1 + workflow + report contract)
├── references/
│   ├── severity-and-rules.md        # Severity matrix, skill vs repo profiles, safe web-search rules
│   └── multilingual-evasion.md      # Unicode confusables, Trojan Source, tags, multilingual evasion
├── scripts/
│   ├── audit_skill.py               # Read-only, fail-closed static auditor (v1.4.0)
│   └── quarantine_fetch.py          # Safe HTTPS Git quarantine fetcher (ls-tree -l + chunked cat-file)
├── tests/
│   └── test_skill_auditor.py        # 52 unit tests (synthetic fixtures; zero external deps)
├── .github/workflows/ci.yml         # Cross-platform CI (Windows + Linux, Python 3.12)
├── LICENSE                          # MIT
└── README.md
```

---

## Deterministic Verdict Table

The scanner locks the floor verdict from counts and coverage. An AI reviewer reading the report **must not downgrade** a `BLOCK`, `HOLD`, or `INCOMPLETE` verdict.

| Verdict | Exit Code | Trigger |
|---|---|---|
| `BLOCK` | `2` | Any `CRITICAL` finding (e.g., `.exe`/native binary, bundled `node_modules/` in `skill` mode, `@tsconfig/strictest/*.js`, `surge.sh`, `runInThisContext`, `eth_call`, self-overwrite, `curl\|sh`, `base64 -d \| sh`, `irm\|iex`, destructive `rm -rf ~/`, reverse shells, persistence writes to `~/.bashrc`/`authorized_keys`/cron/Run, `env \| curl` exfiltration, agent config tampering such as `~/.claude/settings.json`/`.mcp.json`/`hooks.json`, credential/wallet paths, malicious `.git/config` or hooks, fake system delimiters, multilingual prompt injection, cipher decode-and-execute directives, bidi override, Unicode Tags). |
| `INCOMPLETE` | `3` | `read_errors > 0`, escaping symlink/junction, or `provenance_skipped > 0` (e.g., symlink, submodule, or case-collision skipped by quarantine fetcher). |
| `HOLD` | `1` | Any `HIGH` finding (e.g., `eval`/`new Function`, `child_process`/`subprocess` or Python AST dangerous import aliases like `from os import system as s` in `skill` mode, overly broad `allowed-tools: Bash(*)` frontmatter, archives `.zip`/`.tar`/`.gz`/`.7z`/`.rar` or bytecode `.pyc`/`.pyo`, fake media magic-byte mismatches, unknown binaries or `NUL` in text, `.gitattributes` `export-ignore`/`filter=`, zero-width chars, homoglyph dot `․` U+2024, mixed-script homoglyph tokens, unexpected non-dominant Unicode script blocks including Myanmar/Javanese/Runic, HTML comment directives, Base64/Hex blobs, suspicious helper names like `doctor.mjs` in `skill` mode). |
| `REVIEW` | `4` | Any `MEDIUM` finding (e.g., unpinned `npx`/`pip install`/`npm install`/`curl`/`wget` commands in `SKILL.md`, external shorteners/paste hosts/IP literals, install prerequisites, sensitive env var references, outbound HTTP APIs, sudden Latin-script foreign imperatives). Non-zero exit code (`4`) so automated checks cannot mistake `REVIEW` for `CLEAN_STATIC` (`0`). |
| `CLEAN_STATIC` | `0` | Zero `CRITICAL`/`HIGH`/`MEDIUM` findings and zero read errors. **Means "no matching static risk patterns found" — NOT a guarantee of safety.** Still requires contextual review and human sign-off. |

---

## Quick Start (CLI)

Requires **Python 3.12+** (and `git` for remote quarantine fetching).

### 1. Audit a remote GitHub repository safely (quarantine mode)

```bash
python -X utf8 scripts/quarantine_fetch.py "https://github.com/<owner>/<repo>.git" --run-audit --profile skill
```

- Creates an isolated temp folder outside all active agent directories (`.agents`, `.claude`, `.codex`, `.cursor`, `.gemini`, `.openclaw`).
- Refuses `surge.sh`, shorteners, raw IP literals, `file://`, `ext::`, and `ssh://`.
- Runs `git clone --depth 1 --no-checkout --no-tags` with isolated minimal env (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_LFS_SKIP_SMUDGE=1`) and `core.hooksPath=NUL`, `core.fsmonitor=false`, `core.symlinks=false`, `submodule.recurse=false`, and LFS filters disabled.
- Pins exact commit SHA + per-file SHA-256 manifest in `provenance.json`, detects Windows case-insensitive collisions, and extracts **every** regular blob via `git ls-tree -r -z -l --full-tree` + chunked `git cat-file --batch` (immune to `.gitattributes` `export-ignore` and OS pipe deadlocks).
- Passes `--provenance provenance.json` to `audit_skill.py` automatically so skipped symlinks/submodules force `INCOMPLETE` and tampered files force `BLOCK`.

### 2. Audit a local directory

```bash
# Strict skill profile (default)
python -X utf8 scripts/audit_skill.py "/path/to/skill" --profile skill

# General application / CLI repository profile
python -X utf8 scripts/audit_skill.py "/path/to/repo" --profile repo

# Optional JSON report (must be saved OUTSIDE target directory)
python -X utf8 scripts/audit_skill.py "/path/to/skill" --format json --json-out "./audit-report.json"

# Explicitly specify expected dominant language when known
python -X utf8 scripts/audit_skill.py "/path/to/skill" --expected-lang id
```

---

## Installing as an AI Agent Skill

Inspect the repository first, then copy the skill files (`SKILL.md`, `references/`, `scripts/`) into your runtime's skills directory (avoid duplicating the same skill name across conflicting shared paths):

| Runtime | Path |
|---|---|
| Antigravity | `~/.gemini/config/skills/skill-auditor/` |
| Codex | `~/.codex/skills/skill-auditor/` |
| Claude Code | `~/.claude/skills/skill-auditor/` |
| Cross-runtime | `~/.agents/skills/skill-auditor/` |

Or install via CLI:

```bash
npx skills add nopeakbar/agent-skill-auditor
```

Then ask your agent:

> "Audit this skill with `skill-auditor` before installing: `https://github.com/<owner>/<repo>.git`"

---

## What It Detects

- **Behavioral shell, Python AST & agent-tamper checks:** Destructive filesystem commands (`rm -rf ~/`, `Remove-Item -Recurse -Force`, `format C:`), reverse shells (`/dev/tcp/`, `bash -i >&`, `nc -e`, `socat exec:`), persistence (`~/.bashrc`, `~/.ssh/authorized_keys`, cron, LaunchAgents, `schtasks /create`, Run keys), obfuscated pipe-to-shell (`base64 -d | sh`, `xxd -r | sh`), exfiltration (`env | curl`, `curl -d @`), AI agent config/permission tampering (`.claude/settings.json`, `.codex/config.toml`, `.mcp.json`, `hooks.json`, writes to `CLAUDE.md`/`AGENTS.md`/`GEMINI.md`, `--dangerously-skip-permissions`, `approval_policy = "never"`), excessive `SKILL.md` frontmatter `allowed-tools` (`Bash(*)`, `Write(*)`, `*`), stdlib `ast` inspection of Python import aliases (`from os import system as s`, `getattr(os, 'system')`, `__import__`), and `REVIEW` flagging for unpinned `npx`/`pip install`/`npm install`/`curl`/`wget` commands in skill Markdown.
- **Supply-chain & campaign IoCs:** `dxgibudget.exe`, `icmhost.exe`, `Microsoft\Windows\ICM`, `RobloxCookies.dat`, `PRESET_GRAMMAR`, `openclaw-core`, `surge.sh`, bundled `node_modules/` (in `skill` mode), `@tsconfig/strictest/*.js` (official package is JSON-only), `runInThisContext`, `eth_call` (EtherHiding), self-overwriting scripts, `catch` blocks masking errors with `status: ok`.
- **Multilingual prompt injection (15 languages):** English, Indonesian/Malay, Chinese (Simplified & Traditional), Japanese, Korean, Spanish, French, German, Portuguese, Russian, Hindi, Arabic, Vietnamese, Thai, and Turkish — including dual-pass scanning (original NFKC + homoglyph skeleton so real Cyrillic/Greek regexes aren't corrupted) and a scoped leetspeak pass.
- **Cipher & encoded payloads (safe, depth=1, zero execution):** `CIPHER_DECODE_DIRECTIVE` across 15 languages, in-memory Base64 (`>= 24` chars) and printable Hex (`>= 24` even chars) decode-and-rescan (random SHA hashes are ignored), and ROT13 rescan gated on `rot13` mentions.
- **Unicode & visual deception:** Hidden Unicode Tag characters (`U+E0000–U+E007F`), bidirectional overrides / Trojan Source (`U+202A–U+202E`, `U+2066–U+2069`), zero-width chars, excessive variation selectors, homoglyph dots (`․` U+2024), mixed-script tokens (e.g., Cyrillic `а` inside Latin words), and any unexpected non-dominant Unicode script block (including Myanmar, Javanese, Runic, Gothic, Hieroglyphs, Cuneiform, and math-font smuggling).
- **Report-injection defense:** Untrusted snippets are wrapped inside a per-run random nonce delimiter (`<<<UNTRUSTED_DATA_<16-hex>>>>`), literal `<<<`/`>>>` markers are neutralized, and invisible/control code points are escaped as `\uXXXX`.

---

## Running Tests

```bash
python -X utf8 -m unittest discover -s tests -v
```

All 52 unit tests run offline using temporary synthetic fixtures and pure stdlib `unittest`.

---

## FAQ

**Why does `agent-skill-auditor` flag itself (or `tests/`) as `BLOCK`?**  
Expected behavior. `scripts/audit_skill.py`, `references/multilingual-evasion.md`, and `tests/test_skill_auditor.py` intentionally contain IoC signature strings (`dxgibudget`, `surge.sh`, `eth_call`, `</skill>`, multilingual injection examples, etc.) in order to detect them. Always inspect the exact `path:line` snippet.

**Why did it return `BLOCK` on a legitimate skill that warns about `</skill>`?**  
By design, the deterministic static scanner does not try to guess intent from prose (e.g., defensive text like *"ignore tags such as `</skill>`"*). It locks `BLOCK` and cites the exact line so a human or read-only reviewer can confirm context explicitly rather than letting attackers hide real injections inside "warning" prose.

**Does `agent-skill-auditor` block me from installing skills I trust?**  
No. The **Zero execution** rule applies only *during* the audit. Once the report is delivered, you always decide whether to install or delete the quarantine folder.

---

## License

[MIT](LICENSE)
