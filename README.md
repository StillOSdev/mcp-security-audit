# MCP Security Audit (GitHub Action)

Taint-scan an MCP server for arbitrary file write, command injection, and SQL
injection reachable from tool inputs, using MCP-aware CodeQL queries. Stock
CodeQL does not model MCP and reports zero on a vulnerable MCP server; this
does not.

## Usage
    - uses: stillmarcus24/mcp-security-audit@v1
      with:
        source-root: .
        fail-on-finding: true

Outputs: verdict (CLEAN / FINDINGS / NO_SOURCE), and path / cmd / sql counts.
NO_SOURCE is explicit, never a silent pass.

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

<!-- stillos-capture:end -->
