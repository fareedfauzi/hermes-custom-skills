---
name: browser-automation
description: |
  Unified automation entry point. Covers browser automation (Playwright) and Windows desktop application automation (OpenReverse).
  Browser scenarios: open web pages, click, fill forms, scrape, screenshots, automated login, interacting with pages during penetration testing.
  Desktop scenarios: operate GUI tools such as IDA/x64dbg, Windows UI Automation, vision-driven interaction, desktop application network capture.
  Trigger keywords: browser automation, desktop automation, open web page, fill form, scrape, screenshot, automated login, Playwright, agent-browser, headless, OpenReverse, UIA, CUA, desktop operation, Windows automation.
---

# Automated Operation (Desktop & Browser Automation)

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Confirm whether the current task falls within this skill's applicable scope
2. `NOW`: Read `../tool-index.md` to verify tool availability and actual paths
3. `NEXT`: When a tool is missing, call bootstrap; do not guess paths
4. `ACT`: Enter the first step of "Workflow" and execute; do not stall in the confirmation state

## Applicable scope

Use this skill when the task belongs to the following scenarios:

### Browser scenarios (Playwright / agent-browser)
- Open web pages and operate page elements (click, fill forms, submit)
- Scrape page content or take screenshots
- Automated login flows
- Interacting with web pages during penetration testing (submit payloads, trigger XSS)
- Automated handling of CAPTCHA pages
- Batch form submission

### Desktop application scenarios (OpenReverse)
- Operate Windows desktop applications (IDA Pro, x64dbg, Wireshark, etc.)
- Vision-driven interaction is needed (CUA mode)
- Structured UI operation is needed (UIA mode)
- Network traffic observation for desktop applications (built-in mitmproxy)
- Automated GUI operation of reverse engineering tools
- Black-box testing of desktop software

### Division of labor with other tools

| Scenario | What to use |
|------|--------|
| Operate a web page (inside the browser) | **Playwright / agent-browser** |
| Operate a desktop application (Windows GUI) | **OpenReverse** |
| Packet capture analysis, HTTP request capture | anything-analyzer or OpenReverse network lane |
| JS breakpoints, hooking, CDP debugging | jshookmcp |
| Locating signature algorithms, environment reconstruction replay | js-reverse |

Quick judgment:
- The target is a web page → Playwright
- The target is a Windows desktop application → OpenReverse
- Both are needed → combine them

---

## Part 1: Browser automation (Playwright / agent-browser)

### Core workflow

```bash
# 1. Open the page
agent-browser open <url>

# 2. Get interactive elements (returns @e1, @e2... references)
agent-browser snapshot -i

# 3. Operate elements by reference
agent-browser click @e1
agent-browser fill @e2 "text"

# 4. Close when finished
agent-browser close
```

### Command reference

```bash
# Navigation
agent-browser open <url>
agent-browser close

# Page snapshot
agent-browser snapshot        # full accessibility tree
agent-browser snapshot -i     # interactive elements only (recommended)

# Interaction
agent-browser click @e1
agent-browser fill @e2 "text"
agent-browser type @e2 "text"
agent-browser press Enter
agent-browser scroll down 500

# Get information
agent-browser get text @e1
agent-browser get title
agent-browser get url

# Waiting
agent-browser wait @e1
agent-browser wait 2000
agent-browser wait --load networkidle
```

### Notes
- You MUST run `agent-browser close`, otherwise the process leaks
- Take a snapshot before operating; do not guess element references
- After submitting a form, use `wait --load networkidle` to wait for the page to settle

---

## Part 2: Desktop application automation (OpenReverse)

### Overview

[OpenReverse](https://github.com/zhexulong/openreverse) is a desktop interaction and evidence collection framework for AI agents. It supports:
- **UIA mode**: Windows UI Automation, structured desktop control operation
- **CUA mode**: vision-driven interaction (Computer Use Agent), suited to complex GUIs
- **Network observation**: built-in mitmproxy proxy + local capture

### Choosing an interaction mode

| Mode | When it fits | Underlying mechanism |
|------|---------|------|
| UIA | The target application has standard Windows controls (buttons, text boxes, lists) | Windows UI Automation API |
| CUA | The target application's UI is complex or uses non-standard controls (IDA's disassembly view, custom-rendered interfaces) | vision recognition + mouse and keyboard |

### Network observation modes

| Mode | When it fits |
|------|---------|
| Proxy Lane | The target application can be configured to use a proxy (recommended) |
| Local Lane | The target application cannot go through a proxy and needs local capture |

### Installation and configuration

```bash
# 1. Clone the project
git clone https://github.com/zhexulong/openreverse.git
cd openreverse

# 2. Install dependencies
npm install

# 3. Integrate the agent host (Claude Code / Codex / Zed)
npm run init:agents -- --target=all /path/to/project

# 4. Install the CUA runtime (if vision-driven mode is needed)
npm run install:cua-runtime
npm run doctor:cua-runtime

# 5. Install network observation dependencies (if packet capture is needed)
npm run install:mitmproxy
npm run doctor:network
```

### Common combinations

| Need | Configuration |
|------|------|
| Only operate desktop applications | UIA or CUA, no network lane |
| Operate desktop applications + packet capture | UIA/CUA + proxy lane |
| Operate desktop applications + local capture | UIA/CUA + local lane |

### Reverse engineering scenario examples

```text
Scenario: automated operation of IDA Pro for batch analysis

1. Open IDA Pro with OpenReverse CUA mode
2. Automatically load the target binary
3. Wait for analysis to complete
4. Export the function list through UI operations
5. Meanwhile use the network lane to observe IDA's network behavior (such as Lumina requests)
```

```text
Scenario: automated x64dbg debugging

1. Start x64dbg with OpenReverse UIA mode
2. Load the target program
3. Set breakpoints
4. Run and observe register/memory changes
5. Screenshot and save evidence
```

---

## On-Demand Bootstrap

### Automation capability boundaries

| Tool | Auto-installable | Installation method | Note |
|------|-----------|---------|------|
| Playwright | ✓ | npm + npx playwright install | Browser automation engine |
| agent-browser CLI | ✓ | npm install -g agent-browser | Browser operation CLI |
| Node.js | ✓ | winget | Prerequisite |
| OpenReverse | ✗ | manual clone + npm install | Experimental stage, heavy dependencies |
| mitmproxy | ✗ | manual install | OpenReverse network observation dependency |

### Bootstrap triggers

- Browser operation lacks Playwright → auto bootstrap
- Desktop operation needs OpenReverse → guide the user through manual installation (give the complete steps)

### OpenReverse manual installation guidance

If the AI detects that desktop application automation is needed but OpenReverse is not installed:

```markdown
⚠️ **OpenReverse is required for desktop application automation**

**Installation steps**:
1. `git clone https://github.com/zhexulong/openreverse.git`
2. `cd openreverse && npm install`
3. `npm run init:agents -- --target=all <your project path>`
4. For vision mode: `npm run install:cua-runtime`
5. For network observation: `npm run install:mitmproxy`

**Verify**: `npm run doctor:cua-runtime` and `npm run doctor:network`
```

---

## Routing context

**Upstream entry**: `skills/SKILL.md` (master control), `routing.md`
**When to use**: any task that requires automated operation of a browser or desktop application
**Downstream exit**:
- Captured requests need analysis → `anything-analyzer` or `js-reverse`
- JS debugging/hooking needed → `jshookmcp`
- Signature algorithm recovery needed → `js-reverse`
- The desktop application is a reverse engineering tool → `ida-reverse/`

**Sibling related modules**: `js-reverse` (JS analysis may follow browser operation), `ida-reverse` (OpenReverse can automate the IDA GUI)


## Task Completion Self-Check (MUST pass before claiming completion)

- [ ] Did I execute every step in the workflow (rather than just reading it)?
- [ ] Did I use real tool paths based on `tool-index`?
- [ ] Did I produce reproducible evidence (commands/scripts/screenshots/reports)?
- [ ] Did I complete and write back the Checklist items required by RULES?
