# Security policy

mcp-scope is pre-alpha. Do not rely on it to protect production systems yet.

## Reporting a problem

Please report security issues privately through
[GitHub security advisories](https://github.com/dakotaradigan/mcp-scope/security/advisories/new),
not in public issues.

## Design rules

- Security rests on the secret signing key, not on secret code.
- Cryptography comes from Biscuit; this project does not implement its own.
- Every parse, signature or policy error denies the call (fail closed).
- Values reach Datalog only as bound parameters.
- Slips expire after 24 hours by default and never later than 30 days.
- Each slip names the one server it works on. Another server refuses it.
- Argument caps are ranges (0..MAX by default), so a negative value cannot
  pass a maximum.
- A slip that claims a call limit is refused until call counting exists.
- A slip that is present but invalid is denied. It is never treated as an
  anonymous caller.
- Each call is checked against the slip sent with that call, never against the
  slip that opened the session.
- A revocation entry that could never match a slip stops the server at startup.
- The audit log records argument names, never their values.
- Error messages never include key material.
- No real keys in this repository. Tests generate throwaway keys at run time.
