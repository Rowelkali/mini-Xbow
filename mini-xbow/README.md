# Mini XBOW

A lightweight, **human-in-the-loop** autonomous penetration-testing style agent for **authorized lab environments** (Hack The Box, TryHackMe, and similar). It uses a **ReAct** loop (Thought → Action → Observation) orchestrated with **LangGraph**, with strong **command whitelisting**, **timeouts**, and **optional approval** for higher-risk actions.

## Disclaimer

Use **only** on systems and labs you **own** or have **explicit written permission** to test (e.g. your active HTB/THM VPN lab machines). Mini XBOW is for **education and authorized practice**. The authors are not responsible for misuse.

## Features

- **ReAct** reasoning with **LangGraph** state machine
- **Local LLMs only** via [Ollama](https://ollama.com/) (free to run locally; e.g. `llama3.1`, `qwen2.5-coder`)
- **No cloud API keys** — no OpenAI, Anthropic, or other paid hosted models in this project
- **Safe execution**: subprocess with timeouts, whitelist-only tools, risk scoring
- **Session memory**: JSON persistence for targets, loot, notes, and flags
- **Rich** terminal UI for thoughts, actions, and observations
- **Methodology-oriented** prompts: Recon → Scanning → Enumeration → Exploitation → Post-exploitation → Reporting

## Requirements

- Python **3.11+** (3.11–3.13 recommended; some LangChain paths may warn on bleeding-edge interpreters)
- **[Ollama](https://ollama.com/)** installed and running (default API: `http://localhost:11434`)
- Optional: security tools on your **host** (nmap, gobuster, etc.) — the agent only invokes what you whitelist and have available

## Installation

```bash
cd mini-xbow
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux/macOS
source .venv/bin/activate

pip install -r requirements.txt
pip install -e .
```

### Ollama

1. Install Ollama from https://ollama.com/
2. Pull a model:

```bash
ollama pull llama3.1
# or
ollama pull qwen2.5-coder
```

Ensure Ollama is running (default: `http://localhost:11434`). If Ollama runs on another PC, set `llm.ollama_base_url` in `config/config.yaml` to that host’s URL.

## Configuration

Edit `config/config.yaml`:

- `llm.model`: Ollama model tag (must be pulled first)
- `llm.ollama_base_url`: only if Ollama is not on localhost
- `safety.require_approval_for_risk`: `high` (default) — tools at or above this tier prompt for human approval when `human_in_the_loop` is enabled
- `execution.default_timeout_seconds`, `execution.max_scan_timeout_seconds`

## Usage

### Start a session

```bash
python main.py start --target 10.10.10.123 --goal "Capture user and root flags"
```

### Override model name

```bash
python main.py start --target 10.10.10.5 --goal "Get user.txt" --model qwen2.5-coder
```

### Session save/load

Sessions are stored under `./sessions/` as JSON (see `config/config.yaml` → `storage.sessions_dir`).

```bash
python main.py start --target 10.10.10.10 --goal "Enum only" --session-id my_box_01
python main.py resume --session-id my_box_01
```

### Disable human approval (not recommended)

```bash
python main.py start --target 10.10.10.5 --goal "Practice" --no-approval
```

### Run tests

```bash
pytest tests/ -v
```

## Extending tools

1. Add allowed binaries and argument rules in `utils/safety.py` (`TOOL_POLICIES`).
2. Add thin wrappers in `tools/` that call `tools.base.execute_command`.
3. Document the tool in `agent/prompt.py` so the model knows when to use it.

Keep new tooling **aligned with lab ethics**; prefer read-only recon and measured enumeration.

## Example mindset (easy machines)

On typical easy boxes, the agent is guided to:

1. **Recon**: quick port scan, version detection  
2. **Enumeration**: HTTP dirs, obvious misconfigs  
3. **Exploitation**: known CVEs / default creds **only** within lab scope  
4. **Post**: privilege hints (linpeas-style helpers) without destructive actions  
5. **Report**: summarized path and evidence

Actual success depends on your **installed tools**, **model quality**, and **target**.

## Architecture

```text
CLI (main.py)
   → LangGraph (agent/graph.py)
        → reasoner → [human gate] → tool_runner → observer → …
        → reporter → END
   → tools/base.py (subprocess + logging)
   → utils/safety.py (whitelist + risk)
   → utils/storage.py (JSON session)
```

## License

MIT — use responsibly.
