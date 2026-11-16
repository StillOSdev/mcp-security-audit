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
