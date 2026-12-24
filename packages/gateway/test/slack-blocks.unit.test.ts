import { buildPendingRunBlocks, type PendingRunNotifyInfo } from '../src/connectors/slack/notify';

type Block = { type: string; elements?: Array<Record<string, unknown>>; text?: { text: string } };

function run(actionClass: PendingRunNotifyInfo['actionClass']): PendingRunNotifyInfo {
  return {
    correlationId: '11111111-1111-1111-1111-111111111111',
    toolName: 'close_issue',
    actorId: 'agent-001',
    actionClass,
    ttlExpiresAt: new Date('2026-01-01T00:00:00Z'),
  };
}

function actionIds(blocks: unknown[]): unknown[] {
  return (blocks as Block[])
    .filter(b => b.type === 'actions')
    .flatMap(b => (b.elements ?? []).map(e => e['action_id']));
}

describe('buildPendingRunBlocks', () => {
  it('write run → Approve and Reject buttons carrying the correlation id', () => {
    const blocks = buildPendingRunBlocks(run('write'), 'https://pactra.example.com') as Block[];
    expect(actionIds(blocks)).toEqual(['approve', 'reject']);
    const els = blocks.find(b => b.type === 'actions')!.elements!;
    for (const e of els) expect(e['value']).toBe('11111111-1111-1111-1111-111111111111');
  });

  it('destructive run with PUBLIC_UI_URL → only a link button to the UI, no approve', () => {
    const blocks = buildPendingRunBlocks(run('destructive'), 'https://pactra.example.com') as Block[];
    expect(actionIds(blocks)).toEqual(['open_ui']);
    const button = blocks.find(b => b.type === 'actions')!.elements![0]!;
    expect(button['url']).toBe('https://pactra.example.com/');
    expect(JSON.stringify(blocks)).toContain('(destructive action)');
  });

  it('destructive run without PUBLIC_UI_URL → no buttons at all, explanatory context', () => {
    const blocks = buildPendingRunBlocks(run('destructive')) as Block[];
    expect(actionIds(blocks)).toEqual([]);
    expect(JSON.stringify(blocks)).toContain('Destructive actions can only be approved in the Pactra UI.');
    expect(JSON.stringify(blocks)).not.toContain('"approve"');
  });
});
