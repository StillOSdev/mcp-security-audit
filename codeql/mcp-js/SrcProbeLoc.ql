/**
 * @name MCP source locations
 * @kind problem
 * @problem.severity info
 * @id stillos/mcp-src-loc
 */
import javascript
import McpSourcesJs
from RemoteFlowSource s
where s.getSourceType() = mcpToolArgSourceType()
select s, s.getFile().getRelativePath() + ":" + s.getStartLine().toString()
