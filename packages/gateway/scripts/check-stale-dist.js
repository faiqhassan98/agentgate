#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');

const distEntry = path.join(__dirname, '..', 'dist', 'server.js');
const srcDir = path.join(__dirname, '..', 'src');

const YELLOW = '\x1b[33m';
const RESET = '\x1b[0m';

function warn(msg) {
  process.stderr.write(`${YELLOW}[warn] ${msg}${RESET}\n`);
}

if (!fs.existsSync(distEntry)) {
  warn('dist/server.js not found — run npm run build first');
  process.exit(0);
}

const distMtime = fs.statSync(distEntry).mtimeMs;

function findTsFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...findTsFiles(full));
    } else if (entry.name.endsWith('.ts')) {
      results.push(full);
    }
  }
  return results;
}

const stale = findTsFiles(srcDir).some(f => fs.statSync(f).mtimeMs > distMtime);
if (stale) {
  warn('Some src/ files are newer than dist/server.js — run npm run build first');
}
