// Uses the real built MCP entry and its installed standard SDK; no service doubles.
const {createRequire} = require('node:module');
const fs = require('node:fs');
const path = require('node:path');
const [checkout, output, executable] = process.argv.slice(2);
const fromCheckout = createRequire(path.join(checkout, 'package.json'));
const {Client} = fromCheckout('@modelcontextprotocol/sdk/client/index.js');
const {StdioClientTransport} = fromCheckout('@modelcontextprotocol/sdk/client/stdio.js');
async function main() {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ['--unhandled-rejections=strict', path.join(checkout, 'packages/playwright-core/lib/entry/mcp.js'),
      '--extension', '--executable-path', executable],
    cwd: checkout, stderr: 'pipe',
    env: {PWTEST_EXTENSION_CONNECT_TIMEOUT: '500', PLAYWRIGHT_MCP_EXTENSION_TOKEN: 'local-inert-control'},
  });
  const result = {node: process.version, executable, stderr: '', initialized: false, closedBeforeCleanup: false};
  transport.stderr.on('data', chunk => {result.stderr += chunk.toString();});
  const client = new Client({name: 'local-outage-verification', version: '1.0'});
  let closing = false;
  client.onclose = () => {if (!closing) result.closedBeforeCleanup = true;};
  client.onerror = error => {result.transportError = String(error);};
  const started = Date.now();
  try {
    await client.connect(transport, {timeout: 10000});
    result.initialized = true;
    result.pid = transport.pid;
    result.tool = await client.callTool({name: 'browser_tabs', arguments: {action: 'list'}}, undefined, {timeout: 10000});
    result.toolsAfterError = (await client.listTools({}, {timeout: 5000})).tools.map(t => t.name);
  } catch (error) {
    result.error = String(error);
  } finally {
    result.elapsedMs = Date.now() - started;
    closing = true;
    await client.close();
    fs.writeFileSync(output, JSON.stringify(result, null, 2));
    console.log(JSON.stringify({output, initialized: result.initialized, closed: result.closedBeforeCleanup,
      isError: result.tool?.isError, error: result.error, elapsedMs: result.elapsedMs}));
  }
}
main().catch(error => {console.error(error);process.exitCode = 1;});
