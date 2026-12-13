"""PSAST004: model output used without validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from promptsast.models import Finding
from promptsast.rules.psast004_unsafe_output import UnsafeModelOutput
from promptsast.scanner import scan


def _scan(tmp_path: Path, source: str) -> list[Finding]:
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    return scan(tmp_path, rules=[UnsafeModelOutput()])


VULNERABLE = {
    "anthropic_eval": (
        "def run(client, q):\n"
        "    resp = client.messages.create(model='m', messages=[q])\n"
        "    code = resp.content[0].text\n"
        "    return eval(code)\n"
    ),
    "openai_inline_exec": (
        "def run(q):\n"
        "    exec(OpenAI().chat.completions.create(model='m', messages=q)"
        ".choices[0].message.content)\n"
    ),
    "gemini_subprocess_fstring": (
        "import subprocess\n"
        "def run(model, q):\n"
        "    out = model.generate_content(q).text\n"
        "    cmd = f'ls {out}'\n"
        "    subprocess.run(cmd, shell=True)\n"
    ),
    "os_system": (
        "import os\n"
        "async def run(client):\n"
        "    r = await client.responses.create(model='m', input='x')\n"
        "    os.system(r.output_text)\n"
    ),
    "sql_fstring": (
        "def run(client, cursor):\n"
        "    r = client.chat.completions.create(model='m', messages=[])\n"
        "    where = r.choices[0].message.content\n"
        "    cursor.execute(f'SELECT * FROM t WHERE {where}')\n"
    ),
    "sql_on_call_result": (
        "def run(conn, client):\n"
        "    sql = client.messages.create(model='m').content[0].text\n"
        "    conn.cursor().execute(sql)\n"
    ),
    "html_markup": (
        "from markupsafe import Markup\n"
        "def view(llm, q):\n"
        "    answer = llm.invoke(q).content\n"
        "    return Markup(answer)\n"
    ),
    "streamlit_unsafe_html": (
        "import streamlit as st\n"
        "resp = client.messages.create(model='m')\n"
        "st.markdown(resp.content[0].text, unsafe_allow_html=True)\n"
    ),
    "for_loop": (
        "def run(client):\n"
        "    resp = client.messages.create(model='m')\n"
        "    for block in resp.content:\n"
        "        eval(block.text)\n"
    ),
    "litellm": (
        "import litellm, subprocess\n"
        "def run():\n"
        "    r = litellm.completion(model='m', messages=[])\n"
        "    subprocess.check_output(['sh', '-c', r.choices[0].message.content])\n"
    ),
    "self_attribute": (
        "class Agent:\n"
        "    def step(self):\n"
        "        self.reply = self.client.messages.create(model='m').content[0].text\n"
        "        exec(self.reply)\n"
    ),
}


@pytest.mark.parametrize("source", VULNERABLE.values(), ids=VULNERABLE.keys())
def test_vulnerable(tmp_path: Path, source: str) -> None:
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "PSAST004"
    assert f.severity.value == "high"
    assert "without validation" in f.message


SAFE = {
    "eval_of_unrelated_value": "x = input()\nprint(eval('1 + 1'))\n",
    "parameterized_sql": (
        "def run(client, cursor):\n"
        "    name = client.messages.create(model='m').content[0].text\n"
        "    cursor.execute('SELECT * FROM t WHERE name = ?', (name,))\n"
    ),
    "int_sanitizer": (
        "import os\n"
        "def run(client):\n"
        "    n = int(client.messages.create(model='m').content[0].text)\n"
        "    os.system(f'sleep {n}')\n"
    ),
    "shlex_quote": (
        "import shlex, subprocess\n"
        "def run(client):\n"
        "    out = client.messages.create(model='m').content[0].text\n"
        "    subprocess.run(f'echo {shlex.quote(out)}', shell=True)\n"
    ),
    "html_escaped": (
        "import html\n"
        "from markupsafe import Markup\n"
        "def view(client):\n"
        "    t = client.messages.create(model='m').content[0].text\n"
        "    return Markup(html.escape(t))\n"
    ),
    "other_function": (
        "def ask(client):\n"
        "    answer = client.messages.create(model='m').content[0].text\n"
        "    return answer\n"
        "def other(answer):\n"
        "    eval(answer)\n"
    ),
    "unrelated_invoke": "result = handler.invoke(x)\neval(result)\n",
    "printed_only": (
        "def run(client):\n"
        "    r = client.messages.create(model='m')\n"
        "    print(r.content[0].text)\n"
    ),
    "syntax_error": "def run(:\n    eval(client.messages.create())\n",
}


@pytest.mark.parametrize("source", SAFE.values(), ids=SAFE.keys())
def test_safe(tmp_path: Path, source: str) -> None:
    assert _scan(tmp_path, source) == []


def test_location_and_message(tmp_path: Path) -> None:
    [f] = _scan(tmp_path, VULNERABLE["anthropic_eval"])
    assert (f.location.path, f.location.line, f.location.column) == ("app.py", 4, 12)
    assert "`client.messages.create`" in f.message
    assert "`eval` (code execution)" in f.message
    assert f.snippet == "    return eval(code)"


def test_registered_in_default_rules(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(VULNERABLE["os_system"], encoding="utf-8")
    assert [f.rule_id for f in scan(tmp_path)] == ["PSAST004"]
