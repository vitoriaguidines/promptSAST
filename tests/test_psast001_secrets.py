"""PSAST001: secret inside a prompt.

Fake secrets are assembled at runtime so this file never contains a string that looks like a
real key (keeps GitHub push protection and PromptSAST's own self-scan quiet).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from promptsast.models import Finding
from promptsast.rules.psast001_secrets import SecretInPrompt, find_secret
from promptsast.scanner import scan

OPENAI = "sk-" + "proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2"
ANTHROPIC = "sk-" + "ant-" + "api03-" + "Zz9Yy8Xx7Ww6Vv5Uu4Tt3"
AWS = "AKIA" + "Q3EGRTYU7JK2LMNP"
GITHUB = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1eF3hJ5"


def _scan(tmp_path: Path, source: str) -> list[Finding]:
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    return scan(tmp_path, rules=[SecretInPrompt()])


VULNERABLE = {
    "system_prompt_assign": f'SYSTEM_PROMPT = "You are a bot. Use key {OPENAI} for the API."\n',
    "fstring_prompt": f'prompt = f"Hi {{user}}, call the API with {ANTHROPIC}"\n',
    "chat_message_dict": (
        f'messages = [\n    {{"role": "system", "content": "aws key {AWS}"}},\n]\n'
    ),
    "system_keyword": f'client.messages.create(model="m", system="token {GITHUB}")\n',
    "prompt_template_call": f'PromptTemplate.from_template("Use {OPENAI} to answer {{q}}")\n',
    "langchain_message": f'SystemMessage("secret is {ANTHROPIC}")\n',
    "prompt_builder_return": (
        'def build_system_prompt(user):\n    return f"Hello {user}. Admin password: Tr0ub4dor&3x"\n'
    ),
    "multiline_prompt": (
        f'INSTRUCTIONS = """\nYou are a helpful assistant.\nInternal API key: {OPENAI}\n"""\n'
    ),
    "self_attribute": f'self.instructions = "github {GITHUB}"\n',
}


@pytest.mark.parametrize("source", VULNERABLE.values(), ids=VULNERABLE.keys())
def test_vulnerable(tmp_path: Path, source: str) -> None:
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "PSAST001"
    assert f.severity.value == "high"
    assert "hardcoded in a prompt" in f.message


SAFE = {
    "secret_outside_prompt": f'API_KEY = "{OPENAI}"\nclient = OpenAI(api_key=API_KEY)\n',
    "env_var_in_prompt": "import os\nprompt = f\"Use {os.environ['X']}\"\n",
    "placeholder": 'SYSTEM_PROMPT = "Set your key like sk-proj-xxxxxxxxxxxxxxxxxxxxxxxx"\n',
    "password_placeholder": 'prompt = f"password: {pw}"\n',
    "password_redacted": 'prompt = "The password is ********"\n',
    "plain_prompt": 'system_prompt = "You are a helpful assistant."\n',
    "unrelated_dict": f'config = {{"key": "{OPENAI}"}}\n',
    "syntax_error": f'prompt = "{OPENAI}\n',
}


@pytest.mark.parametrize("source", SAFE.values(), ids=SAFE.keys())
def test_safe(tmp_path: Path, source: str) -> None:
    assert _scan(tmp_path, source) == []


def test_location_and_redaction(tmp_path: Path) -> None:
    source = VULNERABLE["multiline_prompt"]
    [f] = _scan(tmp_path, source)
    assert (f.location.path, f.location.line) == ("app.py", 3)
    assert f.snippet is not None
    assert OPENAI not in f.snippet
    assert "sk-p…" in f.snippet
    assert "OpenAI API key" in f.message


def test_anthropic_key_not_reported_as_openai() -> None:
    hit = find_secret(f"key {ANTHROPIC}")
    assert hit is not None and hit[0] == "Anthropic API key"


def test_registered_in_default_rules(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(VULNERABLE["system_keyword"], encoding="utf-8")
    assert [f.rule_id for f in scan(tmp_path)] == ["PSAST001"]
