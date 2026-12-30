/**
 * Session settings that change how stored rows are read (DateStyle, TimeZone,
 * client_encoding, ...) are forced by a startup option on every connection the
 * gateway, its CLIs and migrate.js open (src/db/session.ts). Startup options
 * outrank role and database settings (ALTER ROLE / ALTER DATABASE ... SET), so
 * neither the gateway's login nor a database setting can make a genuine event
 * read differently (and fail its HMAC). The database side is in
 * sessionPins.integration.test.ts.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { pinnedConnection, SESSION_PINS, PINNED_SETTINGS } from '../src/db/session';

// The copy migrate.js uses (it runs without a build).
// eslint-disable-next-line @typescript-eslint/no-require-imports
const script = require('../scripts/session-pins.js') as { SESSION_PINS: string; pinnedConnection: typeof pinnedConnection };
// eslint-disable-next-line @typescript-eslint/no-require-imports
const { parse } = require('pg-connection-string') as { parse: (s: string) => Record<string, unknown> };

describe('pinnedConnection', () => {
  it('names every pinned setting with the value SHOW gives under it', () => {
    for (const [name, value] of Object.entries(PINNED_SETTINGS)) {
      expect(SESSION_PINS).toContain(`-c ${name}=${value.replace(/ /g, '')}`);
    }
    expect(Object.keys(PINNED_SETTINGS).sort()).toEqual(
      ['DateStyle', 'IntervalStyle', 'TimeZone', 'bytea_output', 'client_encoding', 'extra_float_digits', 'standard_conforming_strings'].sort());
  });

  it('puts the pins last in the startup options, after the URL\'s own options (a later -c wins)', () => {
    const r = pinnedConnection('postgres://u:p@db.example:5432/app?options=-c%20DateStyle%3DGerman&sslmode=require');
    expect(r.options).toBe(`-c DateStyle=German ${SESSION_PINS}`);
    const parsed = parse(r.connectionString);
    expect(parsed['options']).toBeUndefined(); // or it would replace ours (pg lets the URL override the config)
    expect(parsed).toMatchObject({ user: 'u', password: 'p', host: 'db.example', port: '5432', database: 'app', sslmode: 'require' });
  });

  it('puts extra options (the clean-up connection\'s) before the pins', () => {
    expect(pinnedConnection('postgres://u@h/db', '-c role=none').options).toBe(`-c role=none ${SESSION_PINS}`);
    expect(pinnedConnection('postgres://u@h/db').options).toBe(SESSION_PINS);
  });

  it('drops client_encoding / encoding from the URL: the server sends UTF8 (pinned) and pg decodes UTF8', () => {
    const parsed = parse(pinnedConnection('postgres://u@h/db?client_encoding=LATIN1&encoding=LATIN1&application_name=x').connectionString);
    expect(parsed['client_encoding']).toBeUndefined();
    expect(parsed['encoding']).toBeUndefined();
    expect(parsed['application_name']).toBe('x');
  });

  it('keeps encoded credentials and a socket host', () => {
    const r = pinnedConnection('postgres://us%40er:p%3Ass%2Fw@/agentgate?host=%2Fvar%2Frun%2Fpostgresql');
    expect(parse(r.connectionString)).toMatchObject({ user: 'us@er', password: 'p:ss/w', host: '/var/run/postgresql', database: 'agentgate' });
  });

  it('the copy migrate.js uses (scripts/session-pins.js) gives the same answers', () => {
    expect(script.SESSION_PINS).toBe(SESSION_PINS);
    for (const [url, extra] of [
      ['postgres://u:p@h:5432/db?options=-c%20TimeZone%3DEST&sslmode=require', undefined],
      ['postgres://u@/db?host=%2Ftmp&client_encoding=SQL_ASCII', '-c role=none'],
      ['postgresql://a:b@h/d', undefined],
    ] as const) {
      expect(script.pinnedConnection(url, extra)).toEqual(pinnedConnection(url, extra));
    }
  });
});

describe('every connection is pinned', () => {
  function files(dir: string, ext: string): string[] {
    return readdirSync(dir).flatMap(f => {
      const p = join(dir, f);
      return statSync(p).isDirectory() ? files(p, ext) : p.endsWith(ext) ? [p] : [];
    });
  }

  it('each Pool and Client the gateway, its CLIs and migrate.js open uses pinnedConnection', () => {
    const root = join(__dirname, '..');
    const sources = [...files(join(root, 'src'), '.ts'), join(root, 'scripts', 'migrate.js')];
    const unpinned: string[] = [];
    let opened = 0;
    for (const f of sources) {
      const text = readFileSync(f, 'utf8');
      for (const ctor of ['new Pool(', 'new Client(']) {
        for (let i = text.indexOf(ctor); i >= 0; i = text.indexOf(ctor, i + 1)) {
          opened++;
          if (!text.slice(i, i + 200).includes('pinnedConnection(')) unpinned.push(`${f.slice(root.length + 1)}@${i}`);
        }
      }
    }
    expect(opened).toBeGreaterThanOrEqual(11); // server (3), 7 CLIs, migrate.js
    expect(unpinned).toEqual([]);
  });
});
