# PromptSAST rules

Each rule finds one kind of mistake that is common in LLM apps and cheap to fix before merge.
Every rule maps to the [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/).

| ID | Name | Severity | Scans | OWASP |
| --- | --- | --- | --- | --- |
| [PSAST001](#psast001-secret-in-prompt) | Secret inside a prompt or prompt template | High | Python | LLM02, LLM07 |
| [PSAST002](#psast002-unpinned-mcp-server) | MCP server without a pinned version | Medium | MCP config | LLM03 |
| [PSAST003](#psast003-overprivileged-mcp-server) | Over-privileged MCP server | High | MCP config | LLM06 |
| [PSAST004](#psast004-unsafe-model-output) | Model output used without validation | High | Python | LLM05 |
| [PSAST005](#psast005-user-input-in-system-prompt) | User input interpolated into the system prompt | Medium | Python | LLM01 |

**MCP config** means the files MCP clients read: `.mcp.json`, `mcp.json` and
`claude_desktop_config.json`.

**Severity** sets the exit code through `--fail-on` (default `high`) and the severity GitHub shows
on the alert: high is reported as `error`, medium as `warning`.

All rules are static: they read the code and never call a model. They look for the common,
recognisable form of each mistake and can miss variants. The **Limits** section of each rule says
what it does not see.

---

## PSAST001: secret-in-prompt

**Severity:** High · **OWASP:** [LLM02 Sensitive Information Disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/),
[LLM07 System Prompt Leakage](https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/)

### Why it matters

Anything in a prompt can come back out. The model can repeat it in an answer, a prompt injection
can ask for it directly, and the full prompt is stored in provider and observability logs. A key
in a system prompt should be treated as already leaked.

### What it detects

A secret in a string literal (including the literal parts of an f-string) that becomes prompt
text:

- assigned to a name such as `system_prompt`, `PROMPT`, `self.instructions` or `template`;
- passed as `system=`, `prompt=`, `instructions=`, `content=`, `messages=`, `template=`,
  `preamble=` or `input=`;
- the `content`, `system`, `prompt`, `instructions` or `template` value of a dict;
- an argument of `PromptTemplate`, `ChatPromptTemplate`, `SystemMessage`, `HumanMessage`,
  `from_template`, `from_messages` and similar;
- returned by a function whose name contains prompt, system, instruction or template.

Secrets are Anthropic, OpenAI, AWS, GitHub, Google, Slack and Hugging Face keys, private key
blocks, and `password=`, `api_key:` or `secret is` followed by a value of 8+ characters. Obvious
placeholders (`your-key`, `xxxx`, `changeme`, `...`) are skipped. The secret is masked in the
report.

```python
# Flagged
SYSTEM_PROMPT = "You manage the shop. Database password: Tr0ub4dor&3, use it for lookups."

client.messages.create(
    model="claude-sonnet-5-5",
    system="Call the billing API with key sk-ant-api03-…",  # a real key here is flagged
    messages=messages,
)
```

### How to fix

Remove the secret from the prompt and **rotate it**: deleting it from the code does not remove it
from git history or from logs. The model never needs a credential. Keep it in the environment or a
secret manager and use it in your own code, for example inside a tool the model calls:

```python
# Fixed: the model asks for a lookup, your code holds the password
SYSTEM_PROMPT = "You manage the shop. Use the lookup_order tool to read orders."


def lookup_order(order_id: str) -> dict:
    db = connect(password=os.environ["DB_PASSWORD"])
    return db.get_order(order_id)
```

### Limits

A secret stored in a variable and inserted later (`f"key: {API_KEY}"`) is not followed. A general
secret scanner (gitleaks, GitHub secret scanning) catches the variable itself.

---

## PSAST002: unpinned-mcp-server

**Severity:** Medium · **OWASP:** [LLM03 Supply Chain](https://genai.owasp.org/llmrisk/llm032025-supply-chain/)

### Why it matters

MCP clients start local servers through package runners such as `npx`, `uvx` or `docker run`.
Without an exact version, each start can download different code from the registry. One
compromised or broken release, and the agent runs it with every permission the server has,
without anyone reviewing the change.

### What it detects

A server whose `command` and `args` fetch a package or image without an exact version:

| Runner | Pinned | Not pinned |
| --- | --- | --- |
| `npx`, `pnpm dlx`, `yarn dlx`, `bunx`, `npm exec` | `pkg@1.2.3` | `pkg`, `pkg@latest`, `pkg@^1.2.0`, `pkg@1` |
| `uvx`, `uv tool run`, `pipx run` | `pkg==1.2.3`, `pkg@1.2.3` | `pkg`, `pkg@latest`, `pkg>=0.6` |
| `docker run`, `podman run` | `image:1.2.3`, `image@sha256:…` | `image`, `image:latest` |
| git sources | a commit hash (`#abc1234`) | a branch or no ref |

Local paths, remote (HTTP or SSE) servers and commands that are not package runners are skipped.

```json
{
  "mcpServers": {
    "github": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"] },
    "fetch": { "command": "uvx", "args": ["mcp-server-fetch"] }
  }
}
```

### How to fix

Pin the exact version, and upgrade on purpose after reading the release notes:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "./docs"]
    },
    "fetch": { "command": "uvx", "args": ["mcp-server-fetch==2025.4.7"] }
  }
}
```

For containers, a digest (`image@sha256:…`) is stronger than a tag, because a tag can be moved.
Dependabot or Renovate can open pull requests when a new version comes out.

### Limits

The rule checks that a version is pinned, not that the pinned version is safe.

---

## PSAST003: overprivileged-mcp-server

**Severity:** High · **OWASP:** [LLM06 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)

### Why it matters

Whatever an MCP server can do, the model can be talked into doing. One prompt injection hidden in
a web page, an issue or a document, and the agent uses every permission the server has. Scoping a
server to its task limits what a successful injection can reach.

### What it detects

- **Filesystem servers** given `/`, a drive root (`C:\`), `~`, `$HOME`, a whole home directory,
  or system folders such as `/etc`.
- **Containers** that mount any of those paths or the Docker socket (root on the host), or that
  run with `--privileged`, `--cap-add ALL`, `--cap-add SYS_ADMIN` or `--pid host`.
- **Shell servers**: packages whose name says they run commands (`shell`, `terminal`, `bash`,
  `exec`, `commands`, `desktop-commander`...).
- **Admin credentials** in `env` (`GITLAB_ADMIN_TOKEN`, `SUPABASE_SERVICE_ROLE_KEY`,
  `ROOT_PASSWORD`...) or a database URL that logs in as a superuser (`postgres`, `root`, `sa`,
  `admin`).

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/"]
    },
    "db": {
      "command": "uvx",
      "args": ["postgres-mcp==0.3.0"],
      "env": { "DATABASE_URL": "postgresql://postgres:pw@db:5432/app" }
    }
  }
}
```

### How to fix

Give each server only what its task needs:

- list the project directories it works on, not `/` or the home folder;
- no host sockets, no privileged containers, and mount only what is needed, read-only where
  possible (`-v ./data:/data:ro`);
- a read-only or narrowly scoped token and a database role with only the grants the task uses;
- an allowlist or a sandbox for anything that runs commands, and human confirmation for
  destructive tools.

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "./docs", "./src"]
    },
    "db": {
      "command": "uvx",
      "args": ["postgres-mcp==0.3.0"],
      "env": { "DATABASE_URL": "${env:READONLY_DATABASE_URL}" }
    }
  }
}
```

### Limits

Only what is written in the config is checked. The scopes of a token loaded from a variable are
not known statically, and a server that is risky under an innocent name is not recognised.

---

## PSAST004: unsafe-model-output

**Severity:** High · **OWASP:** [LLM05 Improper Output Handling](https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/)

### Why it matters

Model output is untrusted input. Anyone who can put text in front of the model (a user, a web page,
a document in a RAG index, a tool result) can steer what it returns. Passing that output to
`eval`, a shell, a SQL string or raw HTML turns a prompt injection into remote code execution, SQL
injection or XSS.

### What it detects

The response of an LLM call that reaches a dangerous function in the same function body:

- **LLM calls:** `*.messages.create`, `*.chat.completions.create`, `*.responses.create`,
  `generate_content`, `litellm.completion`, `ollama.chat`, and LangChain's `invoke` on an object
  named like a model, chain or agent.
- **Followed through** assignments, attribute access, indexing, f-strings, concatenation and
  `for` loops. `int()`, `float()`, `bool()`, `len()`, `shlex.quote()` and HTML escaping stop it.
- **Dangerous functions:** `eval`, `exec`, `compile`; `os.system`, `os.popen`, `subprocess.*`;
  the query of `*.execute`, `*.executemany` and `*.executescript`; `Markup`, `mark_safe`,
  `render_template_string` and `unsafe_allow_html=True`.

```python
resp = client.messages.create(model="claude-sonnet-5-5", max_tokens=256, messages=messages)
code = resp.content[0].text
result = eval(code)  # code execution
subprocess.run(f"git log {code}", shell=True)  # shell command
cursor.execute(f"SELECT * FROM orders WHERE {code}")  # SQL injection
```

### How to fix

Never execute model output. Ask for structured output, validate it against a strict schema, and
map it to an allowlist of actions your code already knows how to do safely:

```python
class Action(BaseModel):
    name: Literal["list_orders", "cancel_order"]
    order_id: int


action = Action.model_validate_json(resp.content[0].text)
HANDLERS[action.name](action.order_id)

cursor.execute("SELECT * FROM orders WHERE id = %s", (action.order_id,))  # parameterized
```

Escape output before rendering it as HTML, and pass shell arguments as a list without
`shell=True`.

### Limits

The analysis stays inside one function and does not track order: it does not see a validation
check placed before the dangerous call, and it does not follow the output into another function or
into a `self` attribute set in a different method. If you validated the value and the finding is a
false positive, moving the validation into a function that returns a parsed type (as above) also
makes the code clearer to reviewers.

---

## PSAST005: user-input-in-system-prompt

**Severity:** Medium · **OWASP:** [LLM01 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)

### Why it matters

The system prompt is where the model expects the developer's instructions. Building it with user
text (`f"You are a tutor. The student asks: {question}"`) lets the user write instructions with
that authority: "ignore the rules above" now comes from the system prompt itself. User text belongs
in a `user` message, where the model knows it is untrusted input. This does not stop prompt
injection on its own, but it removes the easiest path.

### What it detects

User input inside a system prompt:

- **System prompt:** the `system=`, `system_prompt=`, `system_instruction=`, `instructions=` or
  `preamble=` argument of a call; the `content` of a message with role `system` or `developer`
  (dict or `("system", ...)` tuple); `SystemMessage(...)`; a value assigned to a name such as
  `system_prompt` or `self.instructions`.
- **User input:** `input()`, `request.get_json()`, `st.chat_input()` and similar calls, or a name
  that says it holds user text (`user_input`, `query`, `question`, `message`, `request`...).
  Names such as `error_message` or `system_message` are not user input. The value is followed
  through assignments in the same function, as in PSAST004.
- **Not flagged:** input that only picks a value (`TONES[query]`, `A if query else B`), the
  model's reply (`response.choices[0].message`), and chat messages converted in a loop
  (`for msg in messages`).

```python
def answer(question: str) -> str:
    resp = client.messages.create(
        model="claude-sonnet-5-5",
        max_tokens=512,
        system=f"You are a helpful tutor. The student asks: {question}",
        messages=[{"role": "user", "content": question}],
    )
```

### How to fix

Keep the system prompt fixed and send user text in a `user` message. If the system prompt must
vary, choose it from values you control:

```python
TONES = {"formal": "Answer formally.", "casual": "Answer casually."}


def answer(question: str, tone: str) -> str:
    resp = client.messages.create(
        model="claude-sonnet-5-5",
        max_tokens=512,
        system="You are a helpful tutor. " + TONES.get(tone, TONES["formal"]),
        messages=[{"role": "user", "content": question}],
    )
```

### Limits

Template placeholders filled later (`"{question}"` in a `ChatPromptTemplate`) and input that
reaches the prompt through another function are not followed. A system prompt that arrives whole
in a request (`system=request.system`) is not flagged, even if the client controls it. Variables with neutral names
(`text`, `data`) are not recognised as user input.
