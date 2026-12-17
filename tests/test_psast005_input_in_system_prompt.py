"""PSAST005: user input interpolated into the system prompt."""

from __future__ import annotations

from pathlib import Path

import pytest

from promptsast.models import Finding
from promptsast.rules.psast005_input_in_system_prompt import (
    UserInputInSystemPrompt,
    is_system_prompt_name,
    is_user_input_name,
)
from promptsast.scanner import scan


def _scan(tmp_path: Path, source: str) -> list[Finding]:
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    return scan(tmp_path, rules=[UserInputInSystemPrompt()])


VULNERABLE = {
    "anthropic_system_kwarg": (
        "def answer(client, question):\n"
        "    return client.messages.create(\n"
        "        model='m',\n"
        "        system=f'You are a tutor. The student asks: {question}',\n"
        "        messages=[],\n"
        "    )\n"
    ),
    "system_role_dict": (
        "def chat(client, user_input):\n"
        "    messages = [{'role': 'system', 'content': 'Help with: ' + user_input}]\n"
        "    return client.chat.completions.create(model='m', messages=messages)\n"
    ),
    "developer_role_format": (
        "def chat(client, query):\n"
        "    msg = {'role': 'developer', 'content': 'Topic: {}'.format(query)}\n"
        "    return client.responses.create(model='m', input=[msg])\n"
    ),
    "system_prompt_variable": (
        "def build(user_message):\n"
        "    system_prompt = f'Reply in the tone of: {user_message}'\n"
        "    return client.messages.create(model='m', system=system_prompt, messages=[])\n"
    ),
    "flask_request": (
        "from flask import request\n"
        "@app.post('/chat')\n"
        "def chat():\n"
        "    persona = request.json['persona']\n"
        "    SYSTEM = f'You are {persona}.'\n"
        "    return llm(SYSTEM)\n"
    ),
    "langchain_tuple": (
        "def chain(question):\n"
        "    return ChatPromptTemplate.from_messages(\n"
        "        [('system', f'Answer about {question}'), ('human', '{q}')]\n"
        "    )\n"
    ),
    "langchain_system_message": (
        "def run(llm, user_text):\n"
        "    return llm.invoke([SystemMessage(content=f'Rules: {user_text}')])\n"
    ),
    "gemini_system_instruction": (
        "q = input()\nmodel = genai.GenerativeModel('m', system_instruction='Focus on ' + q)\n"
    ),
    "streamlit_chat_input": (
        "import streamlit as st\nagent = Agent(instructions=f'Goal: {st.chat_input()}')\n"
    ),
    "augmented_assign": (
        "def build(base, comment):\n"
        "    system_prompt = base\n"
        "    system_prompt += comment\n"
        "    return system_prompt\n"
    ),
    "self_instructions": (
        "class Bot:\n"
        "    def __init__(self, req):\n"
        "        self.instructions = 'Act as ' + req.args['role']\n"
    ),
    "method_of_the_input": (
        "def build(question):\n    system_prompt = 'About ' + question.strip()\n"
    ),
    "lookup_default": (
        "def build(tones, tone, question):\n    system_prompt = tones.get(tone, question)\n"
    ),
    "tuple_assignment": ("def build(question):\n    system_prompt, n = f'About {question}', 1\n"),
    "loop_over_user_inputs": (
        "def build(questions):\n"
        "    for question in questions:\n"
        "        system_prompt = f'About {question}'\n"
    ),
}


@pytest.mark.parametrize("source", VULNERABLE.values(), ids=VULNERABLE.keys())
def test_vulnerable(tmp_path: Path, source: str) -> None:
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "PSAST005"
    assert f.severity.value == "medium"
    assert "inserted into the system prompt" in f.message


SAFE = {
    "input_in_user_message": (
        "def chat(client, user_input):\n"
        "    return client.messages.create(\n"
        "        model='m',\n"
        "        system='You are a helpful assistant.',\n"
        "        messages=[{'role': 'user', 'content': user_input}],\n"
        "    )\n"
    ),
    "app_controlled_values": (
        "def build(language, today):\n"
        "    system_prompt = f'Answer in {language}. Today is {today}.'\n"
        "    return system_prompt\n"
    ),
    "user_id_is_not_text": (
        "def build(user_id, message_count):\n"
        "    return client.messages.create(\n"
        "        model='m', system=f'User {user_id}, {message_count} messages', messages=[]\n"
        "    )\n"
    ),
    "app_message": (
        "def build(error_message, welcome_message):\n"
        "    system = f'On failure say {error_message}. Greet with {welcome_message}.'\n"
        "    return system\n"
    ),
    "int_sanitized": (
        "def build(query):\n"
        "    system_prompt = f'Use at most {len(query)} words.'\n"
        "    return system_prompt\n"
    ),
    "system_prompt_from_constant": (
        "SYSTEM_PROMPT = 'You are a helpful assistant.'\n"
        "def chat(client, question):\n"
        "    return client.messages.create(\n"
        "        model='m', system=SYSTEM_PROMPT,\n"
        "        messages=[{'role': 'user', 'content': question}],\n"
        "    )\n"
    ),
    "query_engine_attribute": (
        "class Rag:\n"
        "    def build(self):\n"
        "        system_prompt = f'Use the index {self.query_engine.name}'\n"
        "        return system_prompt\n"
    ),
    "template_placeholder": (
        "prompt = ChatPromptTemplate.from_messages([('system', 'Answer: {question}')])\n"
    ),
    # Found by scanning public LLM projects.
    "called_function_name": (
        "def build(self, db):\n"
        "    system_prompt = db.query('select prompt from prompts')\n"
        "    self.instructions = self._build_responses_input(1)\n"
    ),
    "class_name": (
        "class Sig(dspy.Signature):\n"
        "    instructions = dspy.InputField(desc='x')\n"
        "    system = make(FeedbackSignature)\n"
    ),
    "system_field_of_request": (
        "def send(request):\n    return create(model=request.model, system=request.system)\n"
    ),
    "model_reply": (
        "def build(client, response):\n"
        "    system_prompt = client.run().choices[0].message.content\n"
        "    self.system_prompt = response.message.content\n"
    ),
    "loop_over_chat_messages": (
        "def convert(messages):\n"
        "    system = [m for m in messages]\n"
        "    for msg in messages:\n"
        "        if msg['role'] == 'system':\n"
        "            out.append(SystemMessage(content=msg['content']))\n"
    ),
    "input_only_in_condition": (
        "def build(query):\n    system_prompt = LONG if len(query) > 9 or query == 'x' else SHORT\n"
    ),
    "allowlist_lookup": (
        "def build(query):\n"
        "    system_prompt = TONES[query]\n"
        "    return create(system=TONES.get(query, 'Be formal.'))\n"
    ),
    "other_element_of_tuple": ("def build(question):\n    system, messages = None, [question]\n"),
    "unpacked_call": (
        "def build(template, question):\n    prompt, system = template.render(question)\n"
    ),
    "syntax_error": "def build(q:\n    system = f'{q}'\n",
}


@pytest.mark.parametrize("source", SAFE.values(), ids=SAFE.keys())
def test_safe(tmp_path: Path, source: str) -> None:
    assert _scan(tmp_path, source) == []


def test_reported_where_the_prompt_is_built(tmp_path: Path) -> None:
    [f] = _scan(tmp_path, VULNERABLE["system_prompt_variable"])
    assert (f.location.path, f.location.line, f.location.column) == ("app.py", 2, 5)
    assert "`user_message`" in f.message
    assert f.snippet == "    system_prompt = f'Reply in the tone of: {user_message}'"


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("user_input", True),
        ("userPrompt", True),
        ("question", True),
        ("q", True),
        ("request", True),
        ("user_text", True),
        ("user", False),
        ("user_id", False),
        ("message_count", False),
        ("error_message", False),
        ("system_message", False),
        ("query_engine", False),
        ("language", False),
        ("InputField", False),
        ("input_fields", False),
    ],
)
def test_is_user_input_name(name: str, expected: bool) -> None:
    assert is_user_input_name(name) is expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("system", True),
        ("SYSTEM_PROMPT", True),
        ("systemPrompt", True),
        ("instructions", True),
        ("instruction", True),
        ("persona", True),
        ("last_non_system_role", False),
        ("system_info", False),
        ("feedback_instruction", False),
        ("prompt", False),
    ],
)
def test_is_system_prompt_name(name: str, expected: bool) -> None:
    assert is_system_prompt_name(name) is expected


def test_registered_in_default_rules(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(VULNERABLE["anthropic_system_kwarg"], encoding="utf-8")
    assert [f.rule_id for f in scan(tmp_path)] == ["PSAST005"]
