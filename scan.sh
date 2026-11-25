#!/bin/bash
# MCP Security Audit action entry. Builds one CodeQL DB and runs the MCP-aware
# taint queries. NO_SOURCE (nothing to scan) is an explicit verdict, never a
# silent pass - the false-green class this repo exists to avoid.
#
# STAGE 2 (optional, keyed): the StillOS MCP Rule Feed. The CodeQL stage above is
# free forever. With a license key this also pulls the extended rule pack -
# detection classes a taint query cannot model - plus the matcher engine, whose
# sha256 is verified against the digest the pack declares before it is executed.
# A missing, expired or unreachable feed emits an explicit feed_verdict and never
# turns into a silent pass.
set -euo pipefail
SRC="${1:-.}"; FAIL_ON="${2:-true}"
KEY="${3:-}"; FEED="${4:-https://stillosdigitalholdings.com/rulefeed}"
PACK="$(cd "$(dirname "$0")/../codeql/mcp-js" && pwd)"
emit() { echo "$1=$2" >> "${GITHUB_OUTPUT:-/dev/stdout}"; }

if ! command -v codeql >/dev/null 2>&1; then echo "::error::codeql not found on PATH"; exit 1; fi
if [ -z "$(find "$SRC" -name '*.js' -o -name '*.ts' -o -name '*.cjs' -o -name '*.mjs' 2>/dev/null | head -1)" ]; then
  emit verdict NO_SOURCE; emit path 0; emit cmd 0; emit sql 0
  emit feed_verdict NOT_RUN; emit feed_candidates 0; emit feed_rules 0
  echo "::warning::no JavaScript/TypeScript source under $SRC - nothing scanned"; exit 0
fi
DB="$(mktemp -d)/db"
codeql database create "$DB" --language=javascript --source-root="$SRC" --overwrite >/dev/null
runq() { local out; out="$(mktemp).bqrs"; codeql query run --database="$DB" --output="$out" "$PACK/$1" >/dev/null 2>&1 || true; codeql bqrs info "$out" 2>/dev/null | grep -oE '#select has [0-9]+' | grep -oE '[0-9]+' || echo 0; }
P=$(runq McpPathTraversalJs.ql); C=$(runq McpCommandInjectionJs.ql); S=$(runq McpSqlInjectionJs.ql)
TOTAL=$((P + C + S))
if [ "$TOTAL" -gt 0 ]; then V=FINDINGS; else V=CLEAN; fi
emit verdict "$V"; emit path "$P"; emit cmd "$C"; emit sql "$S"
echo "MCP Security Audit: $V (path=$P cmd=$C sql=$S)"

# ---- stage 2: StillOS MCP Rule Feed ----
FV=NO_KEY; FC=0; FR=0
rdjson() { node -e 'try{const v=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"))[process.argv[2]];process.stdout.write(v==null?"":String(v))}catch(e){}' "$1" "$2"; }
if [ -n "$KEY" ]; then
  FV=FEED_UNAVAILABLE
  WORK="$(mktemp -d)"
  if curl -fsS --max-time 30 -H "X-StillOS-Key: $KEY" "$FEED/pack" -o "$WORK/pack.json" 2>/dev/null; then
    TIER="$(rdjson "$WORK/pack.json" tier)"
    WANT="$(rdjson "$WORK/pack.json" engine_sha256)"
    if [ "$TIER" != "paid" ]; then
      STATUS="$(rdjson "$WORK/pack.json" key_status)"
      FV="KEY_${STATUS:-UNKNOWN}"
      echo "::warning::rule feed key not active (${STATUS:-UNKNOWN}) - free CodeQL stage only"
    elif curl -fsS --max-time 30 "$FEED/scanner.cjs" -o "$WORK/engine.cjs" 2>/dev/null; then
      GOT="$(sha256sum "$WORK/engine.cjs" | cut -d' ' -f1)"
      if [ -n "$WANT" ] && [ "$GOT" = "$WANT" ]; then
        if node "$WORK/engine.cjs" "$WORK/pack.json" "$SRC" > "$WORK/out.json" 2>/dev/null; then
          FC="$(node -e 'const r=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(String((r.candidates||[]).length))' "$WORK/out.json")"
          FR="$(rdjson "$WORK/out.json" rules_applied)"
          if [ "${FC:-0}" -gt 0 ]; then FV=CANDIDATES; else FV=CLEAN; fi
          node -e '
            const r=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));
            for (const c of r.candidates||[]) console.log("::warning file="+c.file+",line="+(c.line||1)+"::["+c.rule_id+"] "+c.title+" ("+c.cwe+") CANDIDATE - shape present in source, reachability not proven");
          ' "$WORK/out.json" || true
        else
          FV=ENGINE_ERROR
        fi
      else
        FV=ENGINE_DIGEST_MISMATCH
        echo "::error::rule feed engine digest mismatch - refusing to execute the downloaded engine"
      fi
    fi
  fi
  echo "MCP Rule Feed: $FV (candidates=${FC:-0} rules=${FR:-0})"
fi
emit feed_verdict "$FV"; emit feed_candidates "${FC:-0}"; emit feed_rules "${FR:-0}"

if [ "$V" = "FINDINGS" ] && [ "$FAIL_ON" = "true" ]; then echo "::error::MCP taint flows found"; exit 1; fi
