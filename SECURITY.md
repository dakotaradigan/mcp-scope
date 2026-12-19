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
- Slips expire after 24 hours by default and never later than 365 days.
- Error messages never include key material.
- No real keys in this repository. Tests generate throwaway keys at run time.
