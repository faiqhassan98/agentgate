#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');

const distDir = path.join(__dirname, '..', 'dist');
const srcDir  = path.join(__dirname, '..', 'src');
const strict  = !!process.env.STRICT_STALE_DIST;

const YELLOW = '\x1b[33m';
const RED    = '\x1b[31m';
const RESET  = '\x1b[0m';

function warn(msg) {
  process.stderr.write(`${YELLOW}[warn] ${msg}${RESET}\n`);
}

function die(msg) {
  process.stderr.write(`${RED}[error] ${msg}${RESET}\n`);
  process.exit(1);
}

// In strict mode, die (exit 1). In warn mode, print warning and continue (exit 0).
function report(msg) {
  if (strict) die(msg);
  else warn(msg);
}

function walkJs(dir) {
  if (!fs.existsSync(dir)) return [];
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) results.push(...walkJs(full));
    else if (entry.name.endsWith('.js')) results.push(full);
  }
  return results;
}

function findTsFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) results.push(...findTsFiles(full));
    else if (entry.name.endsWith('.ts')) results.push(full);
  }
  return results;
}

const distEntry = path.join(distDir, 'server.js');
if (!fs.existsSync(distEntry)) {
  report('dist/server.js not found — run npm run build first');
  // report() already called die() (exit 1) in strict mode; in warn mode fall through to exit 0.
  process.exit(0);
}

// Find the OLDEST mtime across ALL .js files in dist/.
// A partially-stale build (e.g. only one file recompiled) is caught because
// we look at the oldest output, not just the entry point.
const distFiles = walkJs(distDir);
if (distFiles.length === 0) {
  report('dist/ contains no .js files — run npm run build first');
  process.exit(0);
}
const oldestDistMtime = Math.min(...distFiles.map(f => fs.statSync(f).mtimeMs));

// Find the NEWEST mtime across all .ts files in src/.
const srcFiles = findTsFiles(srcDir);
const newestSrcMtime = srcFiles.length > 0
  ? Math.max(...srcFiles.map(f => fs.statSync(f).mtimeMs))
  : 0;

if (newestSrcMtime > oldestDistMtime) {
  report('Some src/ files are newer than the oldest dist/ output — run npm run build first');
}
