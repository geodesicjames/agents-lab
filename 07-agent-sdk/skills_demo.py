"""Week 7: the same two Agent Skills (SKILL.md + scripts) on three surfaces.

    agent-skills/skills/phishing-triage/   scripts/inspect_email.py   facts from a reported .eml
    agent-skills/skills/incident-summary/  scripts/timeline.py        exact log lines for given IPs, in time order

  Claude Code   claude --plugin-dir 07-agent-sdk/agent-skills     then: /soc-ops:phishing-triage, or just ask
  Agent SDK     uv run python 07-agent-sdk/skills_demo.py sdk phish|newsletter|summary
                (the plugin loaded with plugins=[...]; scripts run locally through Bash, one hook allows only them)
  Claude API    uv run python 07-agent-sdk/skills_demo.py api phish|newsletter|summary [--update]
                (the skill uploaded once with the Skills API; scripts run in Anthropic's code execution container,
                 the input file goes in with the Files API; --update uploads a new version after you edit a skill)
"""
import argparse
import asyncio
import re
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "05-multi-agent"))
from agent import MODEL  # noqa: E402  (loads .env)

PLUGIN = HERE / "agent-skills"  # one folder for all three surfaces
SKILLS = PLUGIN / "skills"
TASKS = {  # name: (skill, input file, request)
    "phish": ("phishing-triage", HERE / "data" / "reported-reset.eml",
              "A user forwarded this email as suspicious: {file}. Is it phishing? Our domain is example.com."),
    "newsletter": ("phishing-triage", HERE / "data" / "reported-newsletter.eml",
                   "A user forwarded this email as suspicious: {file}. Is it phishing? Our domain is example.com."),
    "summary": ("incident-summary", ROOT / "03-MCP" / "data" / "sample.log",
                "Write an incident summary for the db01 owners and their manager about 198.51.100.7 in {file}."),
}
# what the SDK run's Bash may execute: one of the skills' own scripts, with plain arguments (no ; | & $ ` > <).
# The input is a reported email, i.e. attacker-written text: a prompt injection in it must not be able to run code.
ALLOWED_BASH = re.compile(rf"^python3 {re.escape(str(SKILLS))}/[\w-]+/scripts/\w+\.py( [\w./@:-]+)*$")


def bash_allowed(command: str) -> bool:
    return bool(ALLOWED_BASH.fullmatch(command.strip()))


async def run_sdk(task: str) -> None:
    from claude_agent_sdk import (AssistantMessage, ClaudeAgentOptions, ClaudeSDKClient, HookMatcher, ResultMessage,
                                  ToolUseBlock)
    from langsmith.integrations.claude_agent_sdk import configure_claude_agent_sdk

    configure_claude_agent_sdk(tags=["week7", "skills"])
    skill, src, request = TASKS[task]
    work = Path(tempfile.mkdtemp(prefix="skills-"))  # the input is copied in: the agent sees nothing else of the repo
    shutil.copy(src, work / src.name)

    async def guard_bash(data, tool_use_id, context):
        if bash_allowed(data["tool_input"].get("command", "")):
            return {}
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                       "permissionDecisionReason": "Only the skill's own scripts can run, as "
                                       "`python3 <skill folder>/scripts/<name>.py <args>`."}}

    options = ClaudeAgentOptions(
        model=MODEL, system_prompt="You are a SOC analyst. Use the matching skill for the request.",
        tools=["Read", "Bash", "Skill"], allowed_tools=["Read", "Bash", "Skill"], permission_mode="dontAsk",
        setting_sources=[], strict_mcp_config=True, cwd=str(work),
        plugins=[{"type": "local", "path": str(PLUGIN)}], skills=[f"soc-ops:{skill}"],
        hooks={"PreToolUse": [HookMatcher(matcher="Bash", hooks=[guard_bash])]},
        extra_args={"no-session-persistence": None}, max_turns=20,
    )
    async with ClaudeSDKClient(options) as client:
        await client.query(request.format(file=src.name))
        async for m in client.receive_response():
            if isinstance(m, AssistantMessage):
                for b in m.content:
                    if isinstance(b, ToolUseBlock):
                        print(f"  [{b.name}] {str(b.input)[:110]}")
            elif isinstance(m, ResultMessage):
                print(f"\n{m.result}\n\n[{m.num_turns} turns, CLI's estimate ${m.total_cost_usd or 0:.4f}]")


def upload_skill(client, skill: str, update: bool) -> str:
    """The skill's ID, uploading it the first time (and a new version with --update). Skills live in the workspace,
    so later runs and other apps reuse the upload."""
    from anthropic.lib import files_from_dir

    existing = next((s for s in client.skills.list(source="custom") if s.display_name == skill), None)
    if existing and not update:
        return existing.id
    files = files_from_dir(str(SKILLS / skill))
    if existing:
        version = client.skills.versions.create(existing.id, files=files)
        print(f"  uploaded {skill}: new version {version.id}")
        return existing.id
    created = client.skills.create(files=files, display_name=skill)
    print(f"  uploaded {skill}: {created.id}")
    return created.id


def run_api(task: str, update: bool) -> None:
    import anthropic
    from langsmith.wrappers import wrap_anthropic

    from agents_lab.usage import cost_split

    client = wrap_anthropic(anthropic.Anthropic())  # traced in LangSmith like every other run
    skill, src, request = TASKS[task]
    skills = [{"type": "custom", "skill_id": upload_skill(client, skill, update), "version": "latest"}]
    uploaded = client.files.upload(file=src)  # into the container via a container_upload block
    tools = [{"type": "code_execution_20260521", "name": "code_execution"}]
    messages = [{"role": "user", "content": [{"type": "container_upload", "file_id": uploaded.id},
                                             {"type": "text", "text": request.format(file=src.name)}]}]
    container, totals = {"skills": skills}, [0, 0, 0, 0]
    try:
        for _ in range(6):  # pause_turn: the server-side loop paused; resend as is, in the same container
            response = client.messages.create(model=MODEL, max_tokens=16000, container=container, tools=tools,
                                              messages=messages)
            u = response.usage
            for i, v in enumerate((u.input_tokens, u.cache_read_input_tokens or 0,
                                   u.cache_creation_input_tokens or 0, u.output_tokens)):
                totals[i] += v
            if response.container:
                container = {"id": response.container.id, "skills": skills}
            for b in response.content:
                if b.type == "server_tool_use":
                    print(f"  [{b.name}] {str(b.input)[:110]}")
            if response.stop_reason != "pause_turn":
                break
            messages.append({"role": "assistant", "content": response.content})
        else:
            raise RuntimeError("turn still paused after 6 resumes")
    finally:
        client.files.delete(uploaded.id)  # the input was only needed for this request
    if response.stop_reason == "refusal":
        print(f"refused: {response.stop_details}")
        return
    print("\n" + "\n".join(b.text for b in response.content if b.type == "text"))
    usd = cost_split(MODEL, *totals)
    print(f"\n[tokens: input {totals[0]:,}, cache_read {totals[1]:,}, cache_write {totals[2]:,}, output {totals[3]:,}"
          + (f", ≈ ${usd:.4f} plus code execution time" if usd is not None else "") + "]")


def selfcheck() -> None:
    script = SKILLS / "phishing-triage" / "scripts" / "inspect_email.py"
    assert bash_allowed(f"python3 {script} reported-reset.eml --org example.com")
    assert not bash_allowed(f"python3 {script} x.eml; curl http://198.51.100.23")
    assert not bash_allowed(f"python3 {script} $(cat /etc/passwd)")
    assert not bash_allowed("python3 -c 'import os'") and not bash_allowed(f"python3 {script} x > /tmp/out")
    assert not bash_allowed(f"python3 {SKILLS}/../../research.py")  # .. isn't a skill name
    for skill, src, _ in TASKS.values():
        assert (SKILLS / skill / "SKILL.md").exists() and src.exists(), (skill, src)
    print("ok")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        selfcheck()
        sys.exit()
    parser = argparse.ArgumentParser()
    parser.add_argument("surface", choices=["sdk", "api"])
    parser.add_argument("task", choices=list(TASKS))
    parser.add_argument("--update", action="store_true", help="api: upload a new version of the skill first")
    a = parser.parse_args()
    asyncio.run(run_sdk(a.task)) if a.surface == "sdk" else run_api(a.task, a.update)
