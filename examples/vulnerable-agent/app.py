"""Deliberately vulnerable LLM app: test target for PromptSAST. Do not copy this code."""

import anthropic

client = anthropic.Anthropic()


def answer(question: str) -> str:
    # PSAST005: user input interpolated into the system prompt.
    resp = client.messages.create(
        model="claude-haiku-5-5",
        max_tokens=512,
        system=f"You are a helpful tutor. The student asks: {question}",
        messages=[{"role": "user", "content": question}],
    )
    return resp.content[0].text


def calculate(expression: str) -> object:
    resp = client.messages.create(
        model="claude-haiku-5-5",
        max_tokens=128,
        messages=[{"role": "user", "content": f"Turn into a Python expression: {expression}"}],
    )
    code = resp.content[0].text
    # PSAST004: model output executed without validation.
    return eval(code)
