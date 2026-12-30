'use strict';
/**
 * The session pins for migrate.js, which runs without a build. Same as
 * src/db/session.ts (read that file's comment); test/sessionPins.test.ts keeps
 * the two equal.
 */

const PINNED_SETTINGS = {
  DateStyle: 'ISO, MDY',
  IntervalStyle: 'postgres',
  TimeZone: 'UTC',
  client_encoding: 'UTF8',
  extra_float_digits: '1',
  bytea_output: 'hex',
  standard_conforming_strings: 'on',
};

const SESSION_PINS = Object.entries(PINNED_SETTINGS).map(([k, v]) => `-c ${k}=${v.replace(/ /g, '')}`).join(' ');

const DROPPED = ['options', 'client_encoding', 'encoding'];

function pinnedConnection(url, extraOptions = '') {
  const dummyHost = url.includes('@/');
  let parsed;
  try {
    parsed = new URL(dummyHost ? url.replace('@/', '@pactra-no-host/') : url);
  } catch {
    throw new Error('the database URL could not be parsed');
  }
  const own = parsed.searchParams.get('options') ?? '';
  for (const p of DROPPED) parsed.searchParams.delete(p);
  let connectionString = parsed.toString();
  if (dummyHost) connectionString = connectionString.replace('@pactra-no-host/', '@/');
  return { connectionString, options: [own.trim(), extraOptions.trim(), SESSION_PINS].filter(s => s.length > 0).join(' ') };
}

module.exports = { PINNED_SETTINGS, SESSION_PINS, pinnedConnection };
