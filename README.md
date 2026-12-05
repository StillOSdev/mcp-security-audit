[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/StillOSdev/mcp-security-audit/badge)](https://securityscorecards.dev/viewer/?uri=github.com/StillOSdev/mcp-security-audit)

# MCP Security Audit (GitHub Action)

Taint-scan an MCP server for arbitrary file write, command injection, and SQL
injection reachable from tool inputs, using MCP-aware CodeQL queries. Stock
CodeQL does not model MCP and reports zero on a vulnerable MCP server; this
does not.

## Usage
    - uses: StillOSdev/mcp-security-audit@v1
      with:
        source-root: .
        fail-on-finding: true

Outputs: verdict (CLEAN / FINDINGS / NO_SOURCE), and path / cmd / sql counts.
NO_SOURCE is explicit, never a silent pass.

## Extended rules (optional, paid)

The three CodeQL queries above are free and stay free. They prove a taint flow
from an MCP tool input to a dangerous sink.

Some real MCP bug classes are not taint flows at all, so no query can find them:
a cache partition keyed on a server-supplied name, a protected-resource-metadata
URL fetched without a host allowlist, an exec surface with no auth in the file,
`osascript` reached from a tool argument, a tool list silently replaced on
`list_changed`, a "safe URL" helper that only checks the scheme.

Those are published as a dated, signed rule pack:

```yaml
- uses: StillOSdev/mcp-security-audit@v1
  with:
    source-root: .
    license-key: ${{ secrets.STILLOS_RULE_FEED_KEY }}
```

Every rule's id, title, CWE and rationale are readable for free at
https://stillosdigitalholdings.com/rulefeed - only the patterns are paid, so you
can evaluate the pack before buying it. The engine is served from the same place
and its sha256 is verified against the pack before your runner executes it.

Without a key, or with an expired one, the action runs exactly as it does today
and reports `feed-verdict` so the difference is never a silent pass.

A rule match is a CANDIDATE: the shape is present in source. Reachability is not
proven by the pack.

## Your own dossier

Still OS Digital Holdings LLC measures the MCP and x402 operator
surface. If you run a server, API or agent endpoint, it probably
already has a public, dated dossier:

    https://stillosdigitalholdings.com/ratings/n/<your-host>

Free with no account: your grade, your percentile in a measured
population, and copyable badge markdown.

Check any host: https://stillosdigitalholdings.com/exposure

Something wrong in your dossier? Correct it, free, no account:

    https://stillosdigitalholdings.com/surface/correct?host=<your-host>

<!-- stillos-capture:start -->

---

## Your own dossier

Still OS Digital Holdings LLC measures the MCP and x402 operator surface.
If you run a server, API or agent endpoint, it probably already has a
public, dated dossier:

    https://stillosdigitalholdings.com/ratings/n/<your-host>

Free with no account: your grade, your percentile in a measured
population, and copyable badge markdown.

Check any host: [https://stillosdigitalholdings.com/exposure](https://stillosdigitalholdings.com/exposure?src=gh-mcp-security-audit)

Something wrong in your dossier? Correct it, free, no account:

[https://stillosdigitalholdings.com/surface/correct](https://stillosdigitalholdings.com/surface/correct?src=gh-mcp-security-audit)

What we sell, priced: [https://stillosdigitalholdings.com/f](https://stillosdigitalholdings.com/f?src=gh-mcp-security-audit)

<!-- stillos-capture:end -->