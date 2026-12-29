/**
 * Tests for Slack connector config parsing in loadConfig().
 * Uses the same env-isolation pattern as config.test.ts.
 */

let savedEnv: NodeJS.ProcessEnv;

function setBase(): void {
  process.env.AGENT_ID             = 'agent-001';
  process.env.AGENT_TOKEN          = 'agent-token-that-is-32-chars-min!!';
  process.env.APPROVER_ID          = 'approver-001';
  process.env.APPROVER_TOKEN       = 'approver-token-is-32-chars-min!!';
  process.env.AUDIT_HMAC_KEYS      = 'k1:audit-hmac-key-that-is-32-chars-min!!';
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS         = 'k1:' + 'a'.repeat(64);
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.DATABASE_URL         = 'postgres://localhost/test';
  process.env.REDACTION_HMAC_KEY   = 'redaction-key-that-is-32-chars-min!!';
  process.env.EXECUTOR_ENABLED     = 'false';
}

beforeEach(() => {
  savedEnv = { ...process.env };
  // Clear all slack-related vars
  for (const k of ['SLACK_CONNECTOR_ENABLED', 'SLACK_SIGNING_SECRET', 'SLACK_BOT_TOKEN',
    'SLACK_NOTIFICATION_CHANNEL_ID', 'SLACK_APPROVER_MAP', 'SLACK_SIGNING_SECRET_PREV']) {
    delete process.env[k];
  }
  setBase();
  jest.resetModules();
});

afterEach(() => {
  process.env = savedEnv;
});

function loadConfig() {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  return require('../src/config').loadConfig as () => unknown;
}

it('SLACK_CONNECTOR_ENABLED unset → no slack config (connector disabled by default)', () => {
  const cfg = loadConfig()() as { slack?: unknown };
  expect(cfg.slack).toBeUndefined();
});

it('SLACK_CONNECTOR_ENABLED=false → no slack config', () => {
  process.env.SLACK_CONNECTOR_ENABLED = 'false';
  const cfg = loadConfig()() as { slack?: unknown };
  expect(cfg.slack).toBeUndefined();
});

it('SLACK_CONNECTOR_ENABLED=banana → throws with specific message', () => {
  process.env.SLACK_CONNECTOR_ENABLED = 'banana';
  expect(() => loadConfig()()).toThrow(
    'SLACK_CONNECTOR_ENABLED has an invalid value. Accepted: true | false',
  );
  expect(() => loadConfig()()).not.toThrow(/banana/);
});

it('SLACK_CONNECTOR_ENABLED=true with all required vars → loads SlackConfig', () => {
  process.env.SLACK_CONNECTOR_ENABLED      = 'true';
  process.env.SLACK_SIGNING_SECRET         = 'my-slack-signing-secret-1234567890ab';
  process.env.SLACK_BOT_TOKEN              = 'xoxb-test-bot-token-placeholder';
  process.env.SLACK_NOTIFICATION_CHANNEL_ID = 'C01234567';
  process.env.SLACK_APPROVER_MAP           = 'U12345:approver-001';
  const cfg = loadConfig()() as { slack?: { signingSecret: string; botToken: string; notificationChannelId: string; approverMap: Map<string, string>; signingSecretPrev?: string } };
  expect(cfg.slack).toBeDefined();
  expect(cfg.slack!.signingSecret).toBe('my-slack-signing-secret-1234567890ab');
  expect(cfg.slack!.botToken).toBe('xoxb-test-bot-token-placeholder');
  expect(cfg.slack!.notificationChannelId).toBe('C01234567');
  expect(cfg.slack!.approverMap.get('U12345')).toBe('approver-001');
  expect(cfg.slack!.signingSecretPrev).toBeUndefined();
});

it('SLACK_CONNECTOR_ENABLED=true with SLACK_SIGNING_SECRET_PREV → includes prev key', () => {
  process.env.SLACK_CONNECTOR_ENABLED      = 'true';
  process.env.SLACK_SIGNING_SECRET         = 'my-slack-signing-secret-1234567890ab';
  process.env.SLACK_SIGNING_SECRET_PREV    = 'old-slack-signing-secret-older-xyzabc';
  process.env.SLACK_BOT_TOKEN              = 'xoxb-test-bot-token-placeholder';
  process.env.SLACK_NOTIFICATION_CHANNEL_ID = 'C01234567';
  process.env.SLACK_APPROVER_MAP           = 'U12345:approver-001';
  const cfg = loadConfig()() as { slack?: { signingSecretPrev?: string } };
  expect(cfg.slack!.signingSecretPrev).toBe('old-slack-signing-secret-older-xyzabc');
});

it('SLACK_CONNECTOR_ENABLED=true missing SLACK_SIGNING_SECRET → throws', () => {
  process.env.SLACK_CONNECTOR_ENABLED      = 'true';
  process.env.SLACK_BOT_TOKEN              = 'xoxb-test-bot-token-placeholder';
  process.env.SLACK_NOTIFICATION_CHANNEL_ID = 'C01234567';
  process.env.SLACK_APPROVER_MAP           = 'U12345:approver-001';
  expect(() => loadConfig()()).toThrow('SLACK_SIGNING_SECRET is required when SLACK_CONNECTOR_ENABLED=true');
});

it('SLACK_CONNECTOR_ENABLED=true missing SLACK_BOT_TOKEN → throws', () => {
  process.env.SLACK_CONNECTOR_ENABLED      = 'true';
  process.env.SLACK_SIGNING_SECRET         = 'my-slack-signing-secret-1234567890ab';
  process.env.SLACK_NOTIFICATION_CHANNEL_ID = 'C01234567';
  process.env.SLACK_APPROVER_MAP           = 'U12345:approver-001';
  expect(() => loadConfig()()).toThrow('SLACK_BOT_TOKEN is required when SLACK_CONNECTOR_ENABLED=true');
});

it('SLACK_CONNECTOR_ENABLED=true missing SLACK_NOTIFICATION_CHANNEL_ID → throws', () => {
  process.env.SLACK_CONNECTOR_ENABLED = 'true';
  process.env.SLACK_SIGNING_SECRET    = 'my-slack-signing-secret-1234567890ab';
  process.env.SLACK_BOT_TOKEN         = 'xoxb-test-bot-token-placeholder';
  process.env.SLACK_APPROVER_MAP      = 'U12345:approver-001';
  expect(() => loadConfig()()).toThrow('SLACK_NOTIFICATION_CHANNEL_ID is required when SLACK_CONNECTOR_ENABLED=true');
});

it('SLACK_CONNECTOR_ENABLED=true missing SLACK_APPROVER_MAP → throws', () => {
  process.env.SLACK_CONNECTOR_ENABLED      = 'true';
  process.env.SLACK_SIGNING_SECRET         = 'my-slack-signing-secret-1234567890ab';
  process.env.SLACK_BOT_TOKEN              = 'xoxb-test-bot-token-placeholder';
  process.env.SLACK_NOTIFICATION_CHANNEL_ID = 'C01234567';
  expect(() => loadConfig()()).toThrow('SLACK_APPROVER_MAP is required when SLACK_CONNECTOR_ENABLED=true');
});

it('SLACK_CONNECTOR_ENABLED=true with malformed SLACK_APPROVER_MAP → throws', () => {
  process.env.SLACK_CONNECTOR_ENABLED      = 'true';
  process.env.SLACK_SIGNING_SECRET         = 'my-slack-signing-secret-1234567890ab';
  process.env.SLACK_BOT_TOKEN              = 'xoxb-test-bot-token-placeholder';
  process.env.SLACK_NOTIFICATION_CHANNEL_ID = 'C01234567';
  process.env.SLACK_APPROVER_MAP           = 'U12345-no-colon';
  expect(() => loadConfig()()).toThrow('SLACK_APPROVER_MAP: malformed entry (expected slackUserId:identityId)');
  expect(() => loadConfig()()).not.toThrow(/U12345/);
});
