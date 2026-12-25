# mcp-scope

**Permission slips for AI agents on your MCP server.**

> [!CAUTION]
> **Experimental. Not for production use.** This is a learning project about
> per-call authorization for MCP. Don't put it in front of real users, money or data.
>
> - **No outside security audit.** My own review of `main` found
>   [three serious holes](https://github.com/dakotaradigan/mcp-scope/pull/7).
>   Those are fixed, but assume there are more.
> - **A stolen slip works** until it expires or you revoke it. Nothing ties a slip to its holder.
> - **To revoke a slip early, you edit the server's config and restart it.**
> - **Caps apply per call, not in total.** Four $500 bookings pass a $500 cap.
> - **It relies on private MCP SDK internals**, so an SDK update can break it.
> - **No releases.** The API and the slip format can change in any commit.
>
> [SECURITY.md](SECURITY.md) has the design rules and known gaps.

Give an agent a signed slip that says which tools it may call, with which
number ranges, on which server, until when, and who approved it.
Your MCP server checks the slip on every tool call and blocks anything
outside it.

```text
$ python examples/flight_demo.py
Tools the agent can see: book_flight

OK      book_flight({'destination': 'Denver', 'amount': 420})
        -> Booked a flight to Denver for $420.
BLOCKED book_flight({'destination': 'Tokyo', 'amount': 600})
        -> mcp-scope blocked this call: book_flight: amount must be between 0 and 500
BLOCKED book_flight({'destination': 'Paris', 'amount': -600})
        -> mcp-scope blocked this call: book_flight: amount must be between 0 and 500
BLOCKED cancel_all_bookings({})
        -> mcp-scope blocked this call: cancel_all_bookings is not allowed by this slip
```

What works today: the per-call check, on the official Python MCP SDK (1.x
`FastMCP` and 2.x `MCPServer`). What doesn't exist yet is in the [roadmap](#roadmap).

## How it fits together

![A developer signs a slip and gives it to an agent. The agent sends the slip with every tools/call. The MCP server verifies it with a public key it was given once.](docs/diagrams/today.svg)

The private key stays with whoever signs slips. The server gets the public key
once and that's it: no callback to an issuer, no lookup, no shared secret. Pop
the server and you still can't mint a slip.

The trade-off is the usual one for offline-verifiable tokens. Nothing phones
home, so killing a slip early means telling the server about it, and a stolen
slip works until it expires.

## Try it on a test server

```python
from mcp.server.mcpserver import MCPServer  # mcp 1.x: from mcp.server.fastmcp import FastMCP

from mcp_scope import Verifier, load_public_key  # reads MCP_SCOPE_PUBLIC_KEY
from mcp_scope.server import protect, slip_auth

verifier = Verifier(load_public_key(), server="https://travel.example/mcp")
mcp = MCPServer("travel", **slip_auth(verifier))


@mcp.tool()
def book_flight(destination: str, amount: int) -> str:
    return f"Booked a flight to {destination} for ${amount}."


protect(mcp, verifier)  # the one line that guards every tool
mcp.run(transport="streamable-http")
```

The agent sends its slip as a bearer token (`Authorization: Bearer <slip>`),
so use any MCP client that lets you set a header. `server` is your public URL.
It must match the slip's `--server` character for character.

- `slip_auth` makes the SDK reject a missing, forged, expired or wrong-server
  slip with HTTP 401 before any tool runs. It fails every request until
  `protect` has run with the same verifier, so you can't forget one of the two.
- `protect` checks each `tools/call` against the slip and hides tools the
  slip cannot call from `tools/list`.
- **Slips cover tools, so everything else is closed.** Resources, prompts and
  completions are refused, and their lists come back empty. To open some to any
  valid slip: `protect(mcp, verifier, open_methods=["resources/list", "resources/read"])`.
- Decisions go to the `mcp_scope.audit` logger, one JSON line each, including
  slips refused with a 401. A request with no slip at all gets its 401 from the
  SDK and isn't logged. The lines are `INFO`, so check that your logging setup lets them through.
- For a local (stdio) server, skip `slip_auth` and pass
  `protect(mcp, verifier, slip_source=lambda: os.environ["MCP_SCOPE_SLIP"])`.
- To keep serving callers without a slip (for example a public demo), pass
  `allow_anonymous=True` and leave out `slip_auth`, which turns away callers
  without a slip. A slip that is present but bad is still denied. **In this mode
  a caller without a slip can use everything**, so a slip only limits agents that
  choose to send it. Don't use it on a server with tools you want to restrict.
- To cancel a slip, pass its ID: `Verifier(..., revoked=["4f1d0c9be2a87356"])`.
  The ID is the `slip_id` in the audit log and the `Slip ID` in
  `mcp-scope inspect`. An entry that is not a slip ID stops the server at startup.

## Make a slip

```bash
# Not on PyPI. This installs the current main branch.
pip install "mcp-scope[mcp] @ git+https://github.com/dakotaradigan/mcp-scope"

# 1. Make a key pair. The private key signs slips; keep it secret.
#    The public key goes to your server as MCP_SCOPE_PUBLIC_KEY.
mcp-scope keygen --out issuer.key > public.key

# 2. Sign a slip for one agent, on one server.
mcp-scope grant \
  --tool book_flight --tool search_flights \
  --cap book_flight.amount=500 \
  --server https://travel.example/mcp \
  --issuer dakota --for travel-agent \
  --ttl 12h --key-file issuer.key > slip.txt

# 3. Read it back, with the signature checked.
mcp-scope inspect "$(cat slip.txt)" --public-key "$(cat public.key)"
```

```text
Signature: verified
Slip ID: 4f1d0c9be2a87356

Original slip:
  - Approved by dakota
  - Issued 2026-12-22T04:43:33Z
  - Only on server https://travel.example/mcp
  - For travel-agent
  - Tools: book_flight, search_flights
  - Expires 2026-12-22T16:43:33Z
  - book_flight: amount from 0 to 500
```

## Why

MCP's OAuth sign-in answers *who is this user?* It does not answer *what may
this agent do right now?* A token usually grants everything the user can do
until it expires. mcp-scope adds the missing layer:

- **Least privilege.** A slip names its tools and can cap their whole-number arguments. Other tools are denied, and so are resources and prompts.
- **One server only.** A slip names the server it is for. Other servers refuse it, even if they trust the same key.
- **Short-lived.** 24 hours by default, 30 days at most.
- **Fail closed.** A missing capped argument, an odd value, a forged slip, an
  error while checking: all mean no.

What a cap does not do: it applies per call, so four $500 bookings pass a $500
cap ([call counting](#roadmap) is planned). Arguments without a cap, and any
text argument, are not limited at all.

It is built on [Biscuit](https://www.biscuitsec.org/), a mature token format
with offline attenuation. mcp-scope does not invent its own crypto. Attenuation
lets any holder add rules to a slip without a key. Servers refuse such slips
until [`narrow`](#roadmap) ships.

## How a slip works

A slip is a Biscuit token. Its first block is signed by your private key and
holds Datalog checks such as:

```datalog
check if server($s), $s == "https://travel.example/mcp";
check if tool($t), {"book_flight", "search_flights"}.contains($t);
check if time($now), $now <= 2026-12-22T16:43:33Z;
check if tool($t), $t != "book_flight" or listing(true)
      or arg("amount", $v), $v >= 0, $v <= 500;
```

At call time the server adds facts about the call (`server(...)`,
`tool("book_flight")`, `arg("amount", 600)`, the current time) and runs the
checks. One failed check blocks the call. Only whole-number arguments become
facts, so a capped argument sent as text, a decimal or `true` is blocked. Only
arguments that the tool declares count, so a cap on a misspelled name blocks
every call instead of quietly doing nothing.

All values are passed to Datalog as bound parameters, so a tool or agent name
cannot inject rules.

### Who checks what

![A $600 booking against a $500 slip. WAG, planned, confirms the agent's identity. mcp-scope confirms the tool is on the slip, then blocks the call because 600 is outside 0 to 500.](docs/diagrams/who-checks-what.svg)

WAG answers *who is this?* mcp-scope answers *can they do this, with these
arguments?* The bottom two checks run today on every call. The WAG step is
[planned](#where-this-is-going-wag--a-slip-desk) and happens once, when the slip is issued.

## Keys

| Key | Format | Where it lives |
|---|---|---|
| Private | `ed25519-private/<hex>` | Only with the issuer: a `0600` file or `MCP_SCOPE_PRIVATE_KEY` in a secrets manager |
| Public | `ed25519/<hex>` | Your MCP server config (`MCP_SCOPE_PUBLIC_KEY`). Safe to share. |

Never put the private key on the MCP server. Never commit it.

## Where this is going: WAG + a slip desk

> Planned. None of this is built yet.

![The agent platform issues a WAG to the agent. The agent trades it at the slip desk for a short-lived slip, then calls the MCP server with that slip.](docs/diagrams/with-wag.svg)

Today a human runs `mcp-scope grant` and passes the slip along. The slip desk
automates that part. It's a small issuer that takes a
[WAG](https://claude.com/blog/workload-authorization-grant) assertion, applies your
policy, and returns a short-lived slip as the access token.

It runs as its own service on purpose. The signing key lives there and nowhere
else, so the thing that mints slips and the thing that verifies them never share a box.

## Roadmap

Ideas in rough order, not promises. There are no dates, and finishing the list
would not make this production-ready by itself.

1. ✅ Package, CLI (`keygen`, `grant`, `inspect`), CI
2. ✅ Per-call check and one-line add-on for the Python MCP SDK; server binding; argument ranges; the $600 demo
3. Records and live cancel: a list of every slip made, cancel without a restart, key rotation, and a refusal to start if the private key is on the server
4. Slip desk: a separate service that checks who the agent is (through [WAG](https://claude.com/blog/workload-authorization-grant) or a sign-in service such as Okta), then signs a short-lived slip and records it. The signing key lives only there.
5. `narrow`: hand a smaller slip to another agent, with the full chain in the audit log
6. Call counting (a narrowed slip counts against its parent's total)
7. Bind each slip to its holder, so a stolen slip is useless on its own

Until milestone 7, a slip is a bearer token: whoever holds it can use it
until it expires. Keep slips short-lived and send them only over HTTPS.

## Related work

- [Leastward](https://github.com/Mcqscan/leastward): Rust + Python, Biscuit, with a gateway, an embedded mode, an issuer and call budgets. It does a lot more. mcp-scope is small enough to read in one sitting, and works with the 1.x MCP SDK and stdio servers.
- [DelegateOS](https://github.com/newtro/delegateos): TypeScript multi-agent delegation middleware.
- [MCP authorization spec](https://modelcontextprotocol.io/specification/latest/basic/authorization): the OAuth layer mcp-scope sits on top of.

## Development

```bash
pip install -e '.[dev]'
pytest
ruff check . && ruff format --check .
python examples/flight_demo.py
```

## License

MIT
