# mcp-scope

**Signed permission slips for MCP tool calls.**

Give an AI agent a slip that says exactly what it may do on your MCP server:
which tools, how many calls, argument limits, until when, and who approved it.
The server checks the slip before every tool call and blocks anything outside it.

```text
$ mcp-scope inspect "$SLIP" --public-key "$PUB"
Signature: verified

Original slip:
  - Approved by dakota
  - Issued 2026-12-19T06:49:58Z
  - For travel-agent
  - At most 5 calls
  - Tools: book_flight, search_flights
  - Expires 2027-01-31T23:59:59Z
  - book_flight: amount at most 500
```

> Status: **pre-alpha (milestone 1 of 6).** Slips can be made and read today.
> The MCP server add-on, hand-offs between agents, call counters and revocation
> are next. See [Roadmap](#roadmap). Do not use in production yet.

## Why

MCP's OAuth sign-in answers *who is this user?* It does not answer *what may
this agent do right now?* A token usually grants everything the user can do
until it expires. mcp-scope adds the missing layer:

- **Least privilege.** A slip names its tools and limits. Everything else is denied.
- **Short-lived by default.** 24 hours unless you say otherwise, never more than a year.
- **Safe hand-offs** *(milestone 3)*. An agent can pass a *smaller* slip to a
  sub-agent, offline. It can never make one bigger.
- **An audit trail** *(milestone 3)*. Each call is logged with its full chain:
  "B did this, because A allowed it, because Dakota allowed A."

It is built on [Biscuit](https://www.biscuitsec.org/), a mature token format
with offline attenuation. mcp-scope does not invent its own crypto.

## Quickstart

```bash
pip install mcp-scope   # not on PyPI yet; for now: pip install git+https://github.com/dakotaradigan/mcp-scope

# 1. Make a key pair. The private key signs slips; keep it secret.
mcp-scope keygen --out issuer.key > public.key

# 2. Sign a slip.
mcp-scope grant \
  --tool book_flight --tool search_flights \
  --issuer dakota --for travel-agent \
  --until 2027-01-31 --max-calls 5 \
  --cap book_flight.amount=500 \
  --key-file issuer.key > slip.txt

# 3. Read it back, with the signature checked.
mcp-scope inspect "$(cat slip.txt)" --public-key "$(cat public.key)"
```

### From Python

```python
from datetime import timedelta
from mcp_scope import ArgCap, Scope, SigningKeys, mint, resolve_expiry

keys = SigningKeys.generate()
slip = mint(
    Scope(
        tools=("book_flight",),
        expires=resolve_expiry(ttl=timedelta(hours=12)),
        issuer="dakota",
        subject="travel-agent",
        caps=(ArgCap("book_flight", "amount", 500),),
    ),
    keys.private_key,
)
```

## How a slip works

A slip is a Biscuit token. Its first block is signed by your private key and
holds Datalog checks such as:

```datalog
check if tool($t), {"book_flight", "search_flights"}.contains($t);
check if time($now), $now <= 2027-01-31T23:59:59Z;
check if tool($t), $t != "book_flight" or arg("amount", $v), $v <= 500;
```

At call time the server adds facts about the call (`tool("book_flight")`,
`arg("amount", 600)`, the current time) and runs the checks. One failed check
blocks the call. A capped argument that is missing also blocks the call.

All values are passed to Datalog as bound parameters, so a tool or agent name
cannot inject rules.

## Keys

| Key | Format | Where it lives |
|---|---|---|
| Private | `ed25519-private/<hex>` | Only with the issuer: a `0600` file or `MCP_SCOPE_PRIVATE_KEY` in a secrets manager |
| Public | `ed25519/<hex>` | Your MCP server config (`MCP_SCOPE_PUBLIC_KEY`). Safe to share. |

Never commit a private key. This repo's `.gitignore` and CI secret scan help,
but they are a backstop, not a plan.

## Roadmap

1. ✅ Package, CLI (`keygen`, `grant`, `inspect`), CI
2. Verifier and a one-line add-on for FastMCP servers (tool, expiry and argument checks; `tools/list` filtered to allowed tools)
3. `narrow` (hand a smaller slip to another agent) and the delegation chain in the audit log
4. Call counters and revocation
5. Demo: an agent blocked when it tries to spend $600 on a $500 slip; publish 0.1.0 to PyPI
6. First real user: the MCP server behind [Dakota's AI resume](https://github.com/dakotaradigan/AI_Resume)
7. Agent identity via [WAG](https://claude.com/blog/workload-authorization-grant): bind a slip to a WAG-verified agent, so WAG says *who* the agent is and mcp-scope says *what it may do*. A stolen slip is useless without the matching identity.

## Related work

- [Leastward](https://github.com/Mcqscan/leastward): Rust + Python, Biscuit, gateway and embedded modes. Broader scope; mcp-scope aims to be the small pure-pip drop-in.
- [DelegateOS](https://github.com/newtro/delegateos): TypeScript multi-agent delegation middleware.
- [MCP authorization spec](https://modelcontextprotocol.io/specification/latest/basic/authorization): the OAuth layer mcp-scope sits on top of.

## Development

```bash
pip install -e '.[dev]'
pytest
ruff check . && ruff format --check .
```

## License

MIT
