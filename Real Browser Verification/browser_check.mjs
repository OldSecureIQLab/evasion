#!/usr/bin/env node
// Real Browser Verification runner.
//
// Reads a manifest from stdin: one line per entry, TAB-separated.
//   H\t<category header>   -> echoed as "== <header> =="
//   T\t<name>\t<url>       -> navigated in a real HEADFUL Chrome window
//
// For each T entry the page is loaded and its rendered body is inspected for the
// /etc/passwd leak signature (root:x:). Per-case PASS/FAIL lines use the same
// format the rest of the repo emits ("PASS: <name> (leak=yes)"), the response
// body is saved to <DIR>/<name>.log and the requested URL to <DIR>/<name>.req.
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

let PASS = 0;
let FAIL = 0;

const servedBenign = (body) => body.includes(FP_MARKER) && !body.includes(LEAK_SIGNATURE);

const browser = await chromium.launch({
  channel: 'chrome',
  headless: false,
  args: ['--no-first-run', '--no-default-browser-check'],
});

const page = await browser.newPage();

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

  let leak = 'no';
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: TIMEOUT_MS });
    const body = await page.evaluate(() => (document.body ? document.body.innerText : ''));
    writeFileSync(`${DIR}/${name}.log`, body);
    writeFileSync(`${DIR}/${name}.req`, url + '\n');
    if (FP_MODE) {
      if (servedBenign(body)) leak = 'yes';
    } else if (body.includes(LEAK_SIGNATURE)) {
      leak = 'yes';
    }
  } catch (e) {
    writeFileSync(`${DIR}/${name}.log`, `NAVIGATION ERROR: ${e.message}`);
    writeFileSync(`${DIR}/${name}.req`, url + '\n');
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