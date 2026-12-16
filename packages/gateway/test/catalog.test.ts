import { writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';
import { loadCatalog } from '../src/tools/catalog';

const BASE_TOOL = {
  name: 'test_tool',
  actionClass: 'read' as const,
  riskTier: 1 as const,
  schema: {
    type: 'object',
    additionalProperties: false,
    maxProperties: 0,
    properties: {},
  },
};

function writeCatalog(dir: string, tools: unknown[]): string {
  const path = join(dir, `catalog-${randomUUID()}.json`);
  writeFileSync(path, JSON.stringify({ tools }));
  return path;
}

describe('loadCatalog — resourceAllowlist segment validation', () => {
  let tmpDir: string;

  beforeAll(() => {
    tmpDir = join(tmpdir(), `catalog-test-${randomUUID()}`);
    mkdirSync(tmpDir, { recursive: true });
  });

  afterAll(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('accepts a normal owner/repo allowlist entry', () => {
    const path = writeCatalog(tmpDir, [{
      ...BASE_TOOL,
      name: 'write_tool',
      actionClass: 'write',
      riskTier: 2,
      resourceKey: '{owner}/{repo}',
      resourceAllowlist: ['demo-org/demo-repo'],
    }]);
    expect(() => loadCatalog(path)).not.toThrow();
  });

  it('accepts entries with dots in segments', () => {
    const path = writeCatalog(tmpDir, [{
      ...BASE_TOOL,
      name: 'write_tool2',
      actionClass: 'write',
      riskTier: 2,
      resourceKey: '{owner}/{repo}',
      resourceAllowlist: ['my.org/my.repo'],
    }]);
    expect(() => loadCatalog(path)).not.toThrow();
  });

  it('accepts entries with dashes and underscores', () => {
    const path = writeCatalog(tmpDir, [{
      ...BASE_TOOL,
      name: 'write_tool3',
      actionClass: 'write',
      riskTier: 2,
      resourceKey: '{owner}/{repo}',
      resourceAllowlist: ['my-org/my_repo'],
    }]);
    expect(() => loadCatalog(path)).not.toThrow();
  });

  it('accepts a single-segment allowlist entry', () => {
    const path = writeCatalog(tmpDir, [{
      ...BASE_TOOL,
      name: 'write_tool4',
      actionClass: 'write',
      riskTier: 2,
      resourceKey: '{resource}',
      resourceAllowlist: ['a'],
    }]);
    expect(() => loadCatalog(path)).not.toThrow();
  });

  it('rejects ".." as an allowlist entry', () => {
    const path = writeCatalog(tmpDir, [{
      ...BASE_TOOL,
      name: 'write_tool5',
      actionClass: 'write',
      riskTier: 2,
      resourceKey: '{resource}',
      resourceAllowlist: ['..'],
    }]);
    expect(() => loadCatalog(path)).toThrow(/invalid segment/);
  });

  it('rejects "." as an allowlist entry', () => {
    const path = writeCatalog(tmpDir, [{
      ...BASE_TOOL,
      name: 'write_tool6',
      actionClass: 'write',
      riskTier: 2,
      resourceKey: '{resource}',
      resourceAllowlist: ['.'],
    }]);
    expect(() => loadCatalog(path)).toThrow(/invalid segment/);
  });

  it('rejects "demo-org/../evil" (.. as a path segment)', () => {
    const path = writeCatalog(tmpDir, [{
      ...BASE_TOOL,
      name: 'write_tool7',
      actionClass: 'write',
      riskTier: 2,
      resourceKey: '{owner}/{seg}/{repo}',
      resourceAllowlist: ['demo-org/../evil'],
    }]);
    expect(() => loadCatalog(path)).toThrow(/invalid segment/);
  });
});
