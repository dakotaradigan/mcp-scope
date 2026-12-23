# Changelog

## 0.1.0 (2026-12-23)

First release. You can hand an AI agent a signed permission slip and have
your MCP server enforce it on every single tool call.

**What's in the box**

- `mcp-scope keygen | grant | inspect`. Make an Ed25519 key pair, sign a slip
  (tools, argument ranges, one server, an expiry), and read any slip back in
  plain English with the signature checked.
- `protect(server, verifier)` wraps the tool manager of an `MCPServer`
  (SDK 2.x) or a `FastMCP` (SDK 1.x). It checks every `tools/call` and hides the
  tools a slip can't reach from `tools/list`.
- `slip_auth(verifier)` plugs a `TokenVerifier` into the SDK's bearer auth.
  A missing, forged, expired or wrong-server slip gets a 401 before any of your
  code runs.
- `examples/flight_demo.py`: an agent with a $500 slip tries $600, then -$600,
  then a tool it was never given, and gets blocked three times.

**How it holds up**

- Slips are [Biscuit](https://www.biscuitsec.org/) tokens. The rules are
  signed Datalog checks, and every value goes in as a bound parameter, so a
  tool name can't smuggle in a rule. No homemade crypto.
- Fails closed everywhere. A missing argument, a float or a string where an
  int is capped, a bad signature, an old format, an evaluation error: all of
  them mean no.
- A slip names one server, so it's useless on another server that trusts the
  same key. Caps are ranges (`=500` means 0..500), so negatives can't sneak
  under. The default life is 24 h, and 30 days is the hard max.
- A slip that claims a call limit is refused outright. Counting isn't built
  yet, and a limit nobody enforces is worse than no limit.
- Every decision lands as one JSON line on the `mcp_scope.audit` logger, with
  argument names but never their values.
- 52 tests run on Python 3.10 to 3.13, against MCP SDK 2.x and 1.x, plus a
  real Streamable HTTP round trip.

**Not yet**

Slips are still bearer tokens: whoever holds one can use it until it expires.
Holder binding, hand-offs (`narrow`), call counting, live cancel and the slip
desk are on the [roadmap](https://github.com/dakotaradigan/mcp-scope#roadmap).
