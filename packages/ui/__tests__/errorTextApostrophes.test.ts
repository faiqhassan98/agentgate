import { GATEWAY_AUTH_TEXT, actionErrorText } from '@/lib/gatewayErrors';
import * as login from '@/lib/loginErrors';

/** User-visible sentences use the typographic apostrophe (’), never a straight one ('). */

const CODES = [
  'APPROVAL_EXPIRED', 'PAYLOAD_HASH_MISMATCH', 'PAYLOAD_INTEGRITY_FAILED', 'CATALOG_CHANGED',
  'SELF_APPROVAL_FORBIDDEN', 'DUPLICATE_VOTE', 'OUTCOME_UNKNOWN', 'NOT_FOUND', 'STATE_CONFLICT',
  'INVALID_TRANSITION', 'GATEWAY_UNREACHABLE', 'GATEWAY_AUTH_FAILED', 'RATE_LIMITED', 'AUTH_RATE_LIMITED',
  'SOMETHING_ELSE', null,
];

const texts: Array<[string, string]> = [
  ['GATEWAY_AUTH_TEXT', GATEWAY_AUTH_TEXT],
  ...CODES.flatMap(code => ([429, 500, 502] as const).flatMap(status =>
    (['Approve', 'Reject'] as const).map(verb =>
      [`actionErrorText(${verb}, ${code}, ${status})`, actionErrorText(verb, code, status)] as [string, string]))),
  ...Object.entries(login).filter(([, v]) => typeof v === 'string') as Array<[string, string]>,
  ...([401, 403, 429, 400, 500, 502] as const).flatMap(status =>
    ([null, '30', '300'] as const).flatMap(retry => ([null, 'APP_URL_NOT_SET', 'APP_URL_INVALID'] as const).map(code =>
      [`loginErrorText(${status}, ${retry}, ${code})`, login.loginErrorText(status, retry, code)] as [string, string]))),
];

it('covers both "UI’s settings" messages', () => {
  expect(GATEWAY_AUTH_TEXT).toContain('the UI’s settings');
  expect(login.FORBIDDEN_TEXT).toContain('the UI’s settings');
});

it.each(texts)('%s has no straight apostrophe', (_name, text) => {
  expect(text).not.toContain("'");
});
