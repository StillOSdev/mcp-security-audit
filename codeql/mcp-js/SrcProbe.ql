/**
 * @name MCP source probe
 * @kind problem
 * @problem.severity info
 * @id stillos/mcp-src-probe
 */
import javascript
import McpSourcesJs

from RemoteFlowSource s
where s.getSourceType() = mcpToolArgSourceType()
select s, "MCP tool argument source"
