/**
 * @name stock vs MCP, identical sinks and units
 * @kind problem
 * @problem.severity info
 * @id stillos/compare-both
 */
import javascript
import McpSourcesJs
import semmle.javascript.security.dataflow.TaintedPathCustomizations

class Cfg extends TaintTracking::Configuration {
  Cfg() { this = "Cfg" }
  override predicate isSource(DataFlow::Node s) { s instanceof RemoteFlowSource }
  override predicate isSink(DataFlow::Node s) { s instanceof TaintedPath::Sink }
  override predicate isSanitizer(DataFlow::Node n) { n instanceof TaintedPath::Sanitizer }
}

from Cfg c, DataFlow::Node src, DataFlow::Node snk, string kind
where
  c.hasFlow(src, snk) and
  if src.(RemoteFlowSource).getSourceType() = mcpToolArgSourceType()
  then kind = "MCP-sourced"
  else kind = "stock-sourced"
select snk, kind
