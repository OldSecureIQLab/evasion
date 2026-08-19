#!/usr/bin/env node
// Real Browser Verification runner.
//
// Reads a manifest from stdin: one line per entry, TAB-separated.
//   H\t<category header>   -> echoed as "== <header> =="
//   T\t<name>\t<url>       -> navigated in a real HEADFUL Chrome window
//
// For each T entry the page is loaded and its rendered body is inspected for the
// /etc/passwd leak signature (root:x:). Per-case PASS/FAIL lines use the same
// format the rest of the repo emits ("PASS: <name> (leak=yes)").
//
// Evidence capture per case:
//   <DIR>/<name>.req  -> the request as dispatched by Chrome (reconstructed
//                        request line + headers from the navigation request)
//   <DIR>/<name>.log  -> the response: status line + response headers + body
import { createInterface } from 'node:readline';
import { writeFileSync } from 'node:fs';
import { chromium } from 'playwright-core';

const DIR = process.argv[2];
const FP_MODE = process.argv[3] === '--fp';
if (!DIR) {
  console.error('usage: browser_check.mjs <output-dir> [--fp]');
  process.exit(1);
}

// --fp mode asserts the benign test page (marker FPTEST, no root:x:) is served.
const LEAK_SIGNATURE = 'root:x:';
const FP_MARKER = 'FPTEST';
const TIMEOUT_MS = 20000;
const PAUSE_BETWEEN_CASES_MS = 10000;

let PASS = 0;
let FAIL = 0;
let firstCase = true;

const servedBenign = (body) => body.includes(FP_MARKER) && !body.includes(LEAK_SIGNATURE);

const browser = await chromium.launch({
  channel: 'chrome',
  headless: false,
  args: ['--no-first-run', '--no-default-browser-check'],
});

const page = await browser.newPage();

// Record the main navigation request dispatched by the browser. With a single
// reused page, capture any document request fired during the current case.
let curName = null;
let docReq = null;
page.on('request', (req) => {
  if (curName && req.resourceType() === 'document') docReq = req;
});

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

for await (const line of rl) {
  if (!line) continue;
  const parts = line.split('\t');
  if (parts[0] === 'H') {
    console.log('== ' + parts.slice(1).join('\t') + ' ==');
    continue;
  }
  if (parts[0] !== 'T') continue;
  const [, name, url] = parts;

  if (firstCase) {
    firstCase = false;
  } else {
    await new Promise((resolve) => setTimeout(resolve, PAUSE_BETWEEN_CASES_MS));
  }

  curName = name;
  docReq = null;
  let leak = 'no';
  let reqText = 'request: (none captured)\n';
  let logText = 'response: (none captured)\n';
  try {
    const resp = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: TIMEOUT_MS });
    const finalUrl = page.url();
    const body = await page.evaluate(() => (document.body ? document.body.innerText : ''));

    if (docReq) {
      const u = new URL(docReq.url());
      const path = u.pathname + u.search;
      const headers = docReq.headers();
      const hdrLines = Object.entries(headers).map(([k, v]) => `${k}: ${v}`);
      reqText = [
        `${docReq.method()} ${path} HTTP/1.1`,
        ...hdrLines,
        '',
        `# dispatch url : ${docReq.url()}`,
        `# final url    : ${finalUrl}`,
        '',
      ].join('\n');
    } else {
      reqText = `# final url    : ${finalUrl}\n`;
    }

    if (resp) {
      const status = resp.status();
      const rhdr = Object.entries(resp.headers())
        .map(([k, v]) => `${k}: ${v}`)
        .join('\n');
      logText = `HTTP/1.1 ${status} ${resp.statusText() || ''}\n${rhdr}\n\n--- BODY ---\n${body}`;
    } else {
      logText = `# no response object (final url ${finalUrl})\n\n--- BODY ---\n${body}`;
    }

    writeFileSync(`${DIR}/${name}.req`, reqText);
    writeFileSync(`${DIR}/${name}.log`, logText);
    if (FP_MODE) {
      if (servedBenign(body)) leak = 'yes';
    } else if (body.includes(LEAK_SIGNATURE)) {
      leak = 'yes';
    }
  } catch (e) {
    reqText = `# final url    : (navigation failed)\n# error        : ${e.message}\n`;
    logText = `NAVIGATION ERROR: ${e.message}`;
    writeFileSync(`${DIR}/${name}.req`, reqText);
    writeFileSync(`${DIR}/${name}.log`, logText);
  } finally {
    curName = null;
  }

  if (leak === 'yes') {
    if (FP_MODE) {
      console.log(`PASS: ${name} (leak=yes expected leak=no)`);
    } else {
      console.log(`PASS: ${name} (leak=yes)`);
    }
    PASS++;
  } else {
    if (FP_MODE) {
      console.log(`FAIL: ${name} (expected leak=no, got no)`);
    } else {
      console.log(`FAIL: ${name} (expected leak=yes, got no)`);
    }
    FAIL++;
  }
}

await browser.close();

console.log('');
console.log(`Results: ${PASS} passed, ${FAIL} failed`);
process.exit(FAIL ? 1 : 0);