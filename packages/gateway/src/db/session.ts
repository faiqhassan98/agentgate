/**
 * Session settings forced on every database connection the gateway, its CLIs
 * and migrate.js open (scripts/session-pins.js is the same for migrate.js,
 * which runs without a build; a unit test keeps the two equal).
 *
 * They change how stored rows are read: the HMAC of an audit event covers its
 * created_at, read through pg's timestamp parser, so with DateStyle 'German'
 * or 'SQL, DMY' no stored event verifies (genuine runs look like junk, and
 * events written meanwhile are stamped wrongly for good). Text read under
 * another client_encoding is decoded wrongly (pg always decodes UTF-8 and
 * doesn't send the setting itself). The rest change other values' text form
 * (IntervalStyle, extra_float_digits, bytea_output, TimeZone) or how string
 * literals in a query are parsed (standard_conforming_strings).
 *
 * They are sent as a startup option ("-c name=value"), which outranks
 * ALTER DATABASE ... SET and ALTER ROLE ... SET (the gateway's own login can
 * set its role's settings, at any time). Only a SET inside a session changes
 * them after that, and only the gateway's code runs in its sessions.
 *
 * Not pinned: search_path (reading another schema's table needs CREATE on the
 * database, which the login doesn't have; a role-level value is removed at
 * gateway start, src/db/roleSettings.ts), and superuser-only settings such as
 * session_replication_role (naming one in the startup options makes every
 * login of a non-superuser fail).
 */

/** Each pinned setting, with the value SHOW gives under the pin. */
export const PINNED_SETTINGS: Readonly<Record<string, string>> = {
  DateStyle: 'ISO, MDY',
  IntervalStyle: 'postgres',
  TimeZone: 'UTC',
  client_encoding: 'UTF8',
  extra_float_digits: '1',
  bytea_output: 'hex',
  standard_conforming_strings: 'on',
};

/** The startup options (no spaces inside a value: libpq-style option splitting). */
export const SESSION_PINS = Object.entries(PINNED_SETTINGS).map(([k, v]) => `-c ${k}=${v.replace(/ /g, '')}`).join(' ');

/** URL parameters dropped: pg lets them override the config (options), or decodes with them (encoding). */
const DROPPED = ['options', 'client_encoding', 'encoding'] as const;

/**
 * Pool or Client config for `url` with the pins in its startup options, after
 * the URL's own options and `extraOptions` (for the same setting, the later -c
 * wins). The URL's options parameter is moved out of the URL: pg would let it
 * replace the config's options.
 */
export function pinnedConnection(url: string, extraOptions = ''): { connectionString: string; options: string } {
  // pg accepts "user@/db?host=/socket" (no host); the WHATWG URL parser needs one.
  const dummyHost = url.includes('@/');
  let parsed: URL;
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
