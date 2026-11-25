"""Setup check: packages import, keys load, one traced model call reaches LangSmith.

Run from the repo root:  uv run python 00-setup/check_env.py
"""
import importlib
import os
import sys

from dotenv import load_dotenv

load_dotenv()

ok = True

print("Packages:")
for pkg in ["anthropic", "langchain", "langgraph", "langsmith", "langchain_anthropic", "langchain_mcp_adapters"]:
    try:
        mod = importlib.import_module(pkg)
        print(f"  ok   {pkg} {getattr(mod, '__version__', '')}")
    except ImportError as e:
        ok = False
        print(f"  FAIL {pkg}: {e}")

print("Environment:")
for var in ["ANTHROPIC_API_KEY", "LANGSMITH_API_KEY", "LANGSMITH_TRACING"]:
    present = bool(os.getenv(var))
    ok &= present
    print(f"  {'ok  ' if present else 'MISSING'} {var}")

if not ok:
    sys.exit("\nFix the items above, then rerun.")

print("Model call (traced):")
from langchain.chat_models import init_chat_model  # noqa: E402

model = init_chat_model(os.getenv("MODEL", "claude-sonnet-5-5"), model_provider="anthropic")
reply = model.invoke("Reply with exactly: setup works")
print(f"  {reply.content}")
print(f"\nNow open smith.langchain.com -> project '{os.getenv('LANGSMITH_PROJECT', 'default')}' and look for the trace.")
