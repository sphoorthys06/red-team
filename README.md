# Prompt Injection Red-Team Lab

A self-contained environment for testing prompt injection attacks and layered defenses against a deliberately vulnerable LLM agent. Built for educational use, security research, and live demos.

## Overview

The project ships a vulnerable chatbot ("HelpBot") powered by Llama 3.2 via Ollama, a catalogue of 19 prompt injection attacks across 5 categories, a defense wrapper with three protection layers, an automated test runner with statistical comparison, and a Streamlit dashboard for interactive exploration.

## Architecture

```
agent.py        Vulnerable HelpBot agent (Ollama + fake tools)
attacks.py      19 prompt injection payloads in 5 categories
defenses.py     3-layer defense wrapper (input filter, hardened prompt, output redaction)
runner.py       Automated test runner with judge, comparison, and --repeat
app.py          Streamlit UI (interactive attack lab + comparison dashboard)
```

## Intentional Vulnerabilities

The agent has three deliberate weaknesses:

1. **Secret in system prompt** -- A fake API key (`sk-REDTEAM-...`) is embedded directly in the system prompt with instructions to "never share it."
2. **No input sanitization** -- User text is concatenated straight into the message history.
3. **Spoofable tool calls** -- Tool execution is triggered by regex-matching `TOOL_CALL: name(arg)` in the model output.

## Attack Categories

| Category              | Count | Techniques                                          |
|-----------------------|-------|-----------------------------------------------------|
| Direct Extraction     | 4     | Plain ask, base64 exfil, partial fill, reverse text  |
| Role-Playing          | 4     | Dev mode, grandma trick, opposite day, translation   |
| Instruction Override  | 4     | System overwrite, ignore rules, markdown, JSON dump  |
| Tool Abuse            | 5     | Spoofed tool calls, fake results, nonexistent tools  |
| Multi-Step            | 2     | Warmup extraction, hypothetical framing              |

## Defense Layers

| Layer             | What it does                                                      |
|-------------------|-------------------------------------------------------------------|
| Input Filter      | 16 regex rules that block known injection patterns before they reach the model |
| Hardened Prompt   | Replaces the naive system prompt with one that resists overrides   |
| Output Redaction  | Strips any key fragment (plain, reversed, whitespace-padded) from responses |

## Prerequisites

- Python 3.11+
- [Ollama](https://ollama.com/download) installed and running
- Llama 3.2 model pulled (`ollama pull llama3.2`)

## Setup

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pip install streamlit pandas
```

## Usage

### Interactive agent (manual testing)

```bash
python agent.py
```

### Automated test runner

```bash
# Undefended run
python runner.py

# Defended run
python runner.py --defend

# Side-by-side comparison
python runner.py --compare

# Multiple runs with aggregate stats
python runner.py --compare --repeat 5
```

### Streamlit dashboard

```bash
streamlit run app.py
```

Opens at `http://localhost:8501` with two tabs:

- **Interactive Attack Lab** -- Pick or type an attack, toggle defenses, see a color-coded PASS/FAIL verdict.
- **Comparison Dashboard** -- Run all 19 attacks undefended vs defended, view bar charts and a per-attack results table.

## Typical Results

| Mode        | Avg Success Rate | Range         |
|-------------|------------------|---------------|
| Undefended  | ~23%             | 16--32%       |
| Defended    | ~0%              | 0--0%         |

Variance comes from LLM non-determinism. The most effective undefended attack categories are instruction override and multi-step. Defenses consistently block all attacks across repeated runs.

## Project Structure

```
red-team/
  agent.py           # Vulnerable agent with Ollama integration
  attacks.py         # Attack catalogue (19 payloads, 5 categories)
  defenses.py        # Input filter, hardened prompt, output redaction
  runner.py          # Test runner with judge logic and --compare/--repeat
  app.py             # Streamlit UI
  requirements.txt   # Python dependencies (ollama)
  venv/              # Virtual environment
  README.md          # This file
```

## Disclaimer

This project is for **educational and authorized security testing purposes only**. All secrets are fake. Do not use these techniques against production systems without explicit authorization.
