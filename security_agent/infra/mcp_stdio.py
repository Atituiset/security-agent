"""Local MCP stdio transport to the authenticated, allowlisted tool bridge."""
import asyncio
import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent, ListToolsResult, CallToolResult


def rpc(path, data):
    request = Request(os.environ['SECURITY_TOOL_URL'] + path, data=json.dumps(data).encode(),
                      headers={'Authorization': 'Bearer ' + os.environ['SECURITY_TOOL_TOKEN'], 'Content-Type': 'application/json'})
    try:
        with urlopen(request, timeout=60) as response:
            return json.load(response)
    except HTTPError as exc:
        body = exc.read().decode('utf-8', 'replace')
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = {'error': {'code': 'BRIDGE_ERROR', 'reason': body or str(exc),
                                'fix': 'Retry the tool call; the bridge returned a non-JSON error.',
                                'remaining_budget': {}}}
        if isinstance(parsed, dict):
            return parsed
        return {'error': {'code': 'BRIDGE_ERROR', 'reason': body or str(exc),
                          'fix': 'Retry the tool call.', 'remaining_budget': {}}}


async def main():
    async def list_tools(context, params):
        return ListToolsResult(tools=[Tool(name=t['name'], description=t['description'], inputSchema=t['schema']) for t in rpc('/list', {})])
    async def call_tool(context, params):
        result = await asyncio.to_thread(rpc, '/call', {'name': params.name, 'arguments': params.arguments or {}})
        failed = isinstance(result, dict) and 'error' in result
        return CallToolResult(content=[TextContent(type='text', text=json.dumps(result))], is_error=failed)
    server = Server('security-tools', on_list_tools=list_tools, on_call_tool=call_tool)
    async with stdio_server() as streams:
        await server.run(*streams, server.create_initialization_options())


if __name__ == '__main__':
    asyncio.run(main())
