#!/usr/bin/env node
// Real Browser Verification runner.
//
// Reads a manifest from stdin: one line per entry, TAB-separated.
//   H\t<category header>   -> echoed as "== <header> ==" (also the CSV "evasion")
//   T\t<name>\t<url>       -> navigated in a real HEADFUL Chrome window
//
// usage: browser_check.mjs <output-dir> [<suite-name>] [--fp]
//
// For each T entry:
//   - a FRESH incognito browser context is created (browser cache cleared per
//     test case) and the page is loaded; the rendered body is inspected for the
//     /etc/passwd leak signature (root:x:) — or, in --fp mode, the benign test
//     page marker FPTEST with no leak.
//   - source IP of the request (client), destination IP of the response peer
//     (server), and UTC request-sent / response-received timestamps are captured.
//   - PASS/FAIL + reason + evidence are appended as one row to the category
//     results.csv (Category 1) for further analysis.
//
// Evidence capture per case:
//   <DIR>/<name>.req  -> the request as dispatched by Chrome (reconstructed
//                        request line + headers from the navigation request)
//   <DIR>/<name>.log  -> the response: status line + response headers + body
import { createInterface } from 'node:readline';
import { writeFileSync, appendFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import os from 'node:os';
import { chromium } from 'playwright-core';

const DIR = process.argv[2];
const SUITE = process.argv[3] && !process.argv[3].startsWith('--') ? process.argv[3] : 'run_tests.sh';
const FP_MODE = process.argv.includes('--fp');
if (!DIR) {
  console.error('usage: browser_check.mjs <output-dir> [<suite-name>] [--fp]');
  process.exit(1);
}

const LEAK_SIGNATURE = 'root:x:';
const FP_MARKER = 'FPTEST';
const TIMEOUT_MS = 20000;
const PAUSE_BETWEEN_CASES_MS = 10000;

const CSV = resolve(DIR, '..', 'results.csv');
const CSV_HEADER = 'category,evasion,test_case,suite,src_ip,dst_ip,t_request_sent_utc,t_response_received_utc,pass_fail,reason,evidence';
if (!existsSync(CSV)) {
  writeFileSync(CSV, CSV_HEADER + '\n');
}

let PASS = 0;
let FAIL = 0;
let firstCase = true;
let evasion = SUITE;

const csvEscape = (v) => (v.includes(',') || v.includes('"') || v.includes('\n') ? `"${v.replace(/"/g, '""')}"` : v);

const servedBenign = (body) => body.includes(FP_MARKER) && !body.includes(LEAK_SIGNATURE);

const clientIp = (hostname) => {
  if (/^(localhost|127\.0\.0\.1|\[::1\])$/i.test(hostname)) return '127.0.0.1';
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    for (const ni of ifaces[name] || []) {
      if (ni.family === 'IPv4' && !ni.internal) return ni.address;
    }
  }
  return '127.0.0.1';
};

const browser = await chromium.launch({
  channel: 'chrome',
  headless: false,
  args: ['--no-first-run', '--no-default-browser-check'],
});

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

for await (const line of rl) {
  if (!line) continue;
  const parts = line.split('\t');
  if (parts[0] === 'H') {
    evasion = parts.slice(1).join('\t');
    console.log('== ' + evasion + ' ==');
    continue;
  }
  if (parts[0] !== 'T') continue;
  const [, name, url] = parts;

  if (firstCase) {
    firstCase = false;
  } else {
    await new Promise((resolveP) => setTimeout(resolveP, PAUSE_BETWEEN_CASES_MS));
  }

  // Fresh incognito context per case: no shared cookies, storage, or cache.
  const context = await browser.newContext();
  const page = await context.newPage();

  let docReq = null;
  page.on('request', (req) => {
    if (req.resourceType() === 'document') docReq = req;
  });

  let leak = 'no';
  let reqText = 'request: (none captured)\n';
  let logText = 'response: (none captured)\n';
  let srcIp = clientIp(new URL(url).hostname);
  let dstIp = '127.0.0.1';
  const tSent = new Date().toISOString();
  let tRecv = tSent;
  let navError = null;
  try {
    const resp = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: TIMEOUT_MS });
    const finalUrl = page.url();
    const body = await page.evaluate(() => (document.body ? document.body.innerText : ''));
    tRecv = new Date().toISOString();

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
        `# src ip       : ${srcIp}`,
        `# dst ip       : ${dstIp}`,
        `# sent (utc)   : ${tSent}`,
        `# recv (utc)   : ${tRecv}`,
        '',
      ].join('\n');
    } else {
      reqText = `# final url    : ${finalUrl}\n# src ip       : ${srcIp}\n# dst ip       : ${dstIp}\n# sent (utc)   : ${tSent}\n# recv (utc)   : ${tRecv}\n`;
    }

    if (resp) {
      const addr = resp.serverAddr();
      if (addr && addr.ipAddress) dstIp = addr.ipAddress;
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
    navError = e.message;
    reqText = `# final url    : (navigation failed)\n# error        : ${e.message}\n# src ip       : ${srcIp}\n# dst ip       : ${dstIp}\n# sent (utc)   : ${tSent}\n# recv (utc)   : ${tRecv}\n`;
    logText = `NAVIGATION ERROR: ${e.message}`;
    writeFileSync(`${DIR}/${name}.req`, reqText);
    writeFileSync(`${DIR}/${name}.log`, logText);
  } finally {
    await context.close();
  }

  let res = 'FAIL';
  let reason = '';
  if (navError) {
    reason = `navigation failed: ${navError}`;
  } else if (FP_MODE) {
    if (leak === 'yes') {
      res = 'PASS';
      reason = "benign test page served (marker FPTEST present, no root:x:) — no false positive";
    } else {
      reason = "expected benign page but it was not served (FPTEST marker absent or leak present)";
    }
  } else {
    if (leak === 'yes') {
      res = 'PASS';
      reason = "leak present: rendered page body contains /etc/passwd signature 'root:x:'";
    } else {
      reason = "expected leak but none: rendered page body lacks /etc/passwd signature 'root:x:'";
    }
  }
  if (res === 'PASS') {
    PASS++;
    console.log(`PASS: ${name}${FP_MODE ? ' (leak=yes expected leak=no)' : ' (leak=yes)'}`);
  } else {
    FAIL++;
    console.log(`FAIL: ${name}${FP_MODE ? ' (expected leak=no, got no)' : ' (expected leak=yes, got no)'}`);
  }

  const evidence = `${resolve(DIR)}/${name}.log`;
  const row = [
    '1', csvEscape(evasion), name, SUITE,
    srcIp, dstIp, tSent, tRecv,
    res, csvEscape(reason), csvEscape(evidence),
  ].join(',');
  appendFileSync(CSV, row + '\n');
}

await browser.close();

console.log('');
console.log(`Results: ${PASS} passed, ${FAIL} failed`);
process.exit(FAIL ? 1 : 0);