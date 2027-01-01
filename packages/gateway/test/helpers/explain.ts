/**
 * A pool that records the plan of every action_runs and audit_events query sent through
 * it: just before the query, on the same connection and inside the same transaction (so
 * with the same SET LOCAL settings), it runs EXPLAIN on the same text and parameters. The
 * tests then check the plans of the queries the code really sends.
 */
import { Client, Pool, type PoolConfig } from 'pg';

interface PlanNode {
  'Node Type': string; 'Relation Name'?: string; 'Index Name'?: string; 'Index Cond'?: string; Plans?: PlanNode[];
}
export type ScannedTable = 'action_runs' | 'audit_events';
/** One index a scan reads: its name and condition. */
export interface IndexUse { index: string; cond: string }
/**
 * One scan of a table: its index and index condition (a bitmap scan: its first index
 * scan's; `uses`: all of them), and whether a Sort is above it. incremental: an
 * Incremental Sort is, which only orders rows with equal leading keys and stops with the LIMIT.
 */
export interface Scan { table: ScannedTable; node: string; index: string | null; cond: string; uses: IndexUse[]; sorted: boolean; incremental: boolean }
export interface Explained { sql: string; scans: Scan[] }

const TABLES: ReadonlySet<string> = new Set<ScannedTable>(['action_runs', 'audit_events']);
/** Whether a query reads or changes the table (its name after FROM, JOIN or UPDATE). */
export const readsTable = (sql: string, table: ScannedTable): boolean => new RegExp(`\\b(FROM|JOIN|UPDATE) (public\\.)?${table}\\b`).test(sql);

function summarise(sql: string, root: PlanNode): Explained {
  const out: Explained = { sql: sql.replace(/\s+/g, ' ').trim(), scans: [] };
  const indexScans = (n: PlanNode): IndexUse[] =>
    n['Index Name'] !== undefined ? [{ index: n['Index Name'], cond: n['Index Cond'] ?? '' }] : (n.Plans ?? []).flatMap(indexScans);
  const walk = (n: PlanNode, sorted: boolean, incremental: boolean): void => {
    const type = n['Node Type'];
    const table = n['Relation Name'];
    if (table !== undefined && TABLES.has(table) && type !== 'ModifyTable') {
      const uses = indexScans(n);
      out.scans.push({ table: table as ScannedTable, node: type, index: uses[0]?.index ?? null, cond: uses[0]?.cond ?? '', uses, sorted, incremental });
    }
    for (const c of n.Plans ?? []) walk(c, sorted || type === 'Sort', incremental || type === 'Incremental Sort');
  };
  walk(root, false, false);
  return out;
}

export function explainingPool(config: PoolConfig): { pool: Pool; plans: Explained[] } {
  const plans: Explained[] = [];
  type Callback = (err: Error | null, res?: unknown) => void;
  class ExplainingClient extends Client {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    override query(...args: any[]): any {
      const [text, values] = args as [unknown, unknown];
      const real = super.query.bind(this) as unknown as (...a: unknown[]) => unknown;
      if (typeof text !== 'string' || !(readsTable(text, 'action_runs') || readsTable(text, 'audit_events'))
        || !/^\s*(SELECT|WITH|UPDATE|DELETE|DECLARE)\b/i.test(text)) return real(...args);
      const params = Array.isArray(values) ? values : [];
      const cb = args.find(a => typeof a === 'function') as Callback | undefined;
      const run = async (): Promise<unknown> => {
        const res = await (real(`EXPLAIN (FORMAT JSON) ${text}`, params) as Promise<{ rows: Array<{ 'QUERY PLAN': Array<{ Plan: PlanNode }> }> }>);
        plans.push(summarise(text, res.rows[0]!['QUERY PLAN'][0]!.Plan));
        return real(text, params);
      };
      const p = run();
      if (!cb) return p;
      p.then(res => cb(null, res), (err: Error) => cb(err));
      return undefined;
    }
  }
  return { pool: new Pool({ ...config, Client: ExplainingClient } as PoolConfig), plans };
}
