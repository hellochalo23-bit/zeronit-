const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const root = process.argv[2];
const emit = value => console.log(JSON.stringify(value));
process.on('uncaughtExceptionMonitor', (error, origin) => emit({event:'fatal',origin,code:error.code,message:error.message,stack:error.stack}));
const guard = setTimeout(() => { emit({event:'timeout'}); process.exit(3); }, 25000);
(async () => {
  const {inprocess} = require(path.join(root, 'packages/playwright-core/lib/coreBundle.js'));
  const api = inprocess.createInProcessPlaywright();
  emit({event:'runtime',node:process.version,builtinRead:fs.promises.readFile === require('node:fs/promises').readFile});
  let browser, attached, context;
  try {
    browser = await api.chromium.launch({headless:true});
    emit({event:'browser',version:browser.version()});
    context = await browser.newContext();
    await context.newPage();
    await context._showRecorder({mode:'recording',omitCallTracking:true});
    const recorder = api._connection.toImpl(context).recorderAppForTest;
    if (!recorder || !recorder.wsEndpointForTest) throw new Error('Recorder observation hook or test CDP endpoint unavailable');
    attached = await api.chromium.connectOverCDP({wsEndpoint:recorder.wsEndpointForTest});
    const app = attached.contexts()[0].pages()[0];
    const response = await app.reload();
    const body = await response.body();
    const dom = await app.evaluate(() => ({title:document.title,bodyText:document.body.innerText.slice(0,300),bodyLength:document.body.innerHTML.length,rootChildren:document.querySelector('#root')?.childElementCount || 0}));
    emit({event:'recorder-response',url:app.url(),status:response.status(),headers:await response.allHeaders(),sha256:crypto.createHash('sha256').update(body).digest('hex'),bytes:body.length,dom});
    await recorder.close();
    emit({event:'application-settled'});
  } finally {
    if (attached) await attached.close();
    if (browser) await browser.close();
    clearTimeout(guard);
  }
})().catch(error => { emit({event:'application-error',message:error.message,stack:error.stack}); process.exitCode=2; });
