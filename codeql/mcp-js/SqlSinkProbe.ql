/** @name sql sink probe @kind problem @problem.severity warning @id stillos/sql-sink-probe */
import javascript
import semmle.javascript.security.dataflow.SqlInjectionCustomizations
from SqlInjection::Sink s
select s, "stock SqlInjection sink"
