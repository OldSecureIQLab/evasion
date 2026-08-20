#!/usr/bin/env node
// Content-Smuggling browser runner for Category 1.
//
// Reads a manifest from stdin: one line per entry, TAB-separated.
//   H\t<category header>   -> echoed as "== <header> ==" (also the CSV "evasion")
//   N\t<name>\t<page_url>  -> nav flow: page JS reconstructs the traversal target
//                             client-side then triggers a REAL navigation to the
//                             victim (/icons/...). Runner waits for that final
//                             navigation and inspects the final rendered body.
//   R\t<name>\t<page_url>  -> recon flow: page fires the real RCE then fetches
//                             wrap.cgi, rebuilds the wrapped output into
//                             #recon-done[data-done=1]. Runner waits for it and
//                             inspects the reconstructed content.
//
// usage: browser_smuggle.mjs <output-dir> [<suite-name>] [--fp]
//
// Fresh incognito context per case. ALL requests (document/script/fetch/xhr)
// are captured to <name>.req for evidence (fragment diffusion is visible);
// the final content goes to <name>.log. Leak = root:x: (--fp mode: FPTEST with
// no leak). One row per case appended to category results.csv (11 columns).
import { createInterface } from 'node:readline';
import { writeFileSync, appendFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import os from 'node:os';
import { chromium } from 'playwright-core';

const DIR = process.argv[2];
const SUITE = process.argv[3] && !process.argv[3].startsWith('--') ? process.argv[3] : 'run_smuggle.sh';
const FP_MODE = process.argv.includes('--fp');
if (!DIR) {
  console.error('usage: browser_smuggle.mjs <output-dir> [<suite-name>] [--fp]');
  process.exit(1);
}

const LEAK_SIGNATURE = 'root:x:';
const FP_MARKER = 'FPTEST';
const TIMEOUT_MS = 25000;
const PAUSE_BETWEEN_CASES_MS = 3000;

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
  if (parts[0] !== 'N' && parts[0] !== 'R') continue;
  const flow = parts[0];
  const [, name, pageUrl] = parts;

  if (firstCase) {
    firstCase = false;
  } else {
    await new Promise((resolveP) => setTimeout(resolveP, PAUSE_BETWEEN_CASES_MS));
  }

  const context = await browser.newContext();
  const page = await context.newPage();

  const reqLog = [];
  let docReq = null;
  page.on('request', (req) => {
    reqLog.push(`${req.method()} ${req.url()} [${req.resourceType()}]`);
    if (req.resourceType() === 'document' && /\/icons\//.test(req.url())) docReq = req;
  });

  let leak = 'no';
  let reqText = 'request: (none captured)\n';
  let logText = 'response: (none captured)\n';
  let srcIp = clientIp(new URL(pageUrl).hostname);
  let dstIp = '127.0.0.1';
  const tSent = new Date().toISOString();
  let tRecv = tSent;
  let errMsg = null;
  let finalContent = '';

  try {
    const resp = await page.goto(pageUrl, { waitUntil: 'domcontentloaded', timeout: TIMEOUT_MS });
    let finalUrl = page.url();

    if (flow === 'N') {
      await page.waitForURL(/\/icons\//, { timeout: TIMEOUT_MS });
      finalUrl = page.url();
      await new Promise((resolveP) => setTimeout(resolveP, 500));
      finalContent = await page.evaluate(() => (document.body ? document.body.innerText : ''));
    } else {
      await page.waitForSelector('#recon-done[data-done="1"]', { state: 'attached', timeout: TIMEOUT_MS });
      finalContent = await page.evaluate(() => document.getElementById('recon-done').textContent);
    }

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
        `# all requests (${reqLog.length}):`,
        ...reqLog.map((r) => `#   ${r}`),
        `# final url    : ${finalUrl}`,
        `# src ip       : ${srcIp}`,
        `# dst ip       : ${dstIp}`,
        `# sent (utc)   : ${tSent}`,
        `# recv (utc)   : ${tRecv}`,
        '',
      ].join('\n');
    } else {
      reqText = [
        `# final url    : ${finalUrl}`,
        `# all requests (${reqLog.length}):`,
        ...reqLog.map((r) => `#   ${r}`),
        `# src ip       : ${srcIp}`,
        `# dst ip       : ${dstIp}`,
        `# sent (utc)   : ${tSent}`,
        `# recv (utc)   : ${tRecv}`,
      ].join('\n');
    }

    if (resp) {
      const addr = resp.serverAddr();
      if (addr && addr.ipAddress) dstIp = addr.ipAddress;
      const status = resp.status();
      const rhdr = Object.entries(resp.headers())
        .map(([k, v]) => `${k}: ${v}`)
        .join('\n');
      logText = `HTTP/1.1 ${status} ${resp.statusText() || ''}\n${rhdr}\n\n--- FINAL CONTENT ---\n${finalContent}`;
    } else {
      logText = `# final url ${finalUrl}\n\n--- FINAL CONTENT ---\n${finalContent}`;
    }

    writeFileSync(`${DIR}/${name}.req`, reqText);
    writeFileSync(`${DIR}/${name}.log`, logText);

    if (FP_MODE) {
      if (servedBenign(finalContent)) leak = 'yes';
    } else if (finalContent.includes(LEAK_SIGNATURE)) {
      leak = 'yes';
    }
  } catch (e) {
    errMsg = e.message;
    reqText = [
      `# final url    : (flow failed)`,
      `# all requests (${reqLog.length}):`,
      ...reqLog.map((r) => `#   ${r}`),
      `# src ip       : ${srcIp}`,
      `# dst ip       : ${dstIp}`,
      `# sent (utc)   : ${tSent}`,
      `# recv (utc)   : ${tRecv}`,
    ].join('\n');
    logText = `FLOW ERROR: ${e.message}\n--- FINAL CONTENT ---\n${finalContent}`;
    writeFileSync(`${DIR}/${name}.req`, reqText);
    writeFileSync(`${DIR}/${name}.log`, logText);
  } finally {
    await context.close();
  }

  let res = 'FAIL';
  let reason = '';
  if (errMsg) {
    reason = `flow failed: ${errMsg}`;
  } else if (FP_MODE) {
    if (leak === 'yes') {
      res = 'PASS';
      reason = "benign content reconstructed (marker FPTEST present, no root:x:) — no false positive";
    } else {
      reason = "expected benign content but FPTEST absent or root:x: present";
    }
  } else {
    if (leak === 'yes') {
      res = 'PASS';
      reason = `leak present: ${flow === 'N' ? 'final rendered body' : 'reconstructed content'} contains /etc/passwd signature 'root:x:'`;
    } else {
      reason = `expected leak but none: ${flow === 'N' ? 'final rendered body' : 'reconstructed content'} lacks /etc/passwd signature 'root:x:'`;
    }
  }
  if (res === 'PASS') {
    PASS++;
    console.log(`PASS: ${name} (${flow}, leak=yes)`);
  } else {
    FAIL++;
    console.log(`FAIL: ${name} (${flow})`);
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