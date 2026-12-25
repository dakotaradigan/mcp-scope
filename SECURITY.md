# Security policy

**mcp-scope is experimental. Do not use it in production.** It has had no outside
security audit. The rules below are what the code aims for, not a guarantee.

## Reporting a problem

Please report security issues privately through
[GitHub security advisories](https://github.com/dakotaradigan/mcp-scope/security/advisories/new),
not in public issues.

## Design rules

- Security rests on the secret signing key, not on secret code.
- Cryptography comes from Biscuit; this project does not implement its own.
- Every parse, signature or policy error denies the call (fail closed).
- Values reach Datalog only as bound parameters.
- Slips expire after 24 hours by default. mcp-scope does not sign one that lasts
  longer than 30 days.
- Each slip names the one server it works on. Another server refuses it.
- Argument caps are ranges (0..MAX by default), so a negative value cannot
  pass a maximum.
- Only arguments the tool declares count toward a cap. The SDK drops the rest, so
  a made-up argument must not satisfy one.
- A slip covers tools. Resources, prompts and other methods are refused unless
  the server owner opens them.
- A slip with blocks added by its holder is refused before any of their rules run.
- A slip that claims a call limit is refused until call counting exists.
- A slip that is present but invalid is denied. It is never treated as an
  anonymous caller. Neither is an Authorization header that cannot be read.
- Each call is checked against the slip sent with that call, never against the
  slip that opened the session.
- A revocation entry that could never match a slip stops the server at startup.
- The audit log records argument names, never their values. Names are cut, so a
  caller cannot push its own slip ID out of a log line.
- `protect` refuses to start on an SDK that does not run tools through it.
- Error messages never include key material.
- No real keys in this repository. Tests generate throwaway keys at run time.

## Known gaps

- A stolen slip works until it expires or is revoked. See the roadmap in the README.
- A pydantic `AliasPath` on a tool argument gets around a cap on that argument,
  because pydantic advertises a name that it does not read. Do not cap one.
