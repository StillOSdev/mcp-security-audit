/**
 * @name sources visible to the taint config
 * @kind problem
 * @problem.severity info
 * @id stillos/mcp-srcintaint
 */
import javascript
import McpSourcesJs
from McpToolArgSource s
select s, "source visible as McpToolArgSource"
