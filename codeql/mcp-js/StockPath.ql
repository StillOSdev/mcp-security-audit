/**
 * @name stock tainted path
 * @kind problem
 * @problem.severity error
 * @id stillos/stock-path
 */
import javascript
import semmle.javascript.security.dataflow.TaintedPathCustomizations

class StockCfg extends TaintTracking::Configuration {
  StockCfg() { this = "StockCfg" }
  override predicate isSource(DataFlow::Node s) { s instanceof RemoteFlowSource }
  override predicate isSink(DataFlow::Node s) { s instanceof TaintedPath::Sink }
  override predicate isSanitizer(DataFlow::Node n) { n instanceof TaintedPath::Sanitizer }
}
from StockCfg c, DataFlow::Node src, DataFlow::Node snk
where c.hasFlow(src, snk)
select snk, "stock finding"
