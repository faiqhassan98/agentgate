import { Badge, type BadgeTone } from './Badge';
import { SafeText } from './SafeText';
import { verdictLabel, type PolicyVerdict } from '@/lib/escalation';

const VERDICT_TONE: Record<string, BadgeTone> = { allow: 'neutral', escalate: 'warning', block: 'danger' };

/**
 * The policy engine's per-rule verdicts as stored (metadata.policy), in stored
 * order, collapsed by default. Each verdict is written out, not just coloured.
 * Renders nothing when no verdicts were stored.
 */
export function PolicyVerdicts({ verdicts, className }: { verdicts: PolicyVerdict[]; className?: string }) {
  if (verdicts.length === 0) return null;
  return (
    <details data-policy-verdicts className={`rounded-md border border-line ${className ?? ''}`}>
      <summary className="cursor-pointer rounded-md px-3 py-2 text-xs font-medium text-fg-muted hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">
        Policy engine · {verdicts.length} rule{verdicts.length === 1 ? '' : 's'}, in order
      </summary>
      <ol className="divide-y divide-line border-t border-line">
        {verdicts.map((v, i) => (
          <li key={`${v.rule}-${i}`} data-verdict={v.rule} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
            <span className="font-mono text-fg"><SafeText text={v.rule} /></span>
            <span className="flex items-center gap-2">
              {v.reason && <code className="font-mono text-fg-muted"><SafeText text={v.reason} /></code>}
              <Badge tone={VERDICT_TONE[v.outcome] ?? 'neutral'}><SafeText text={verdictLabel(v.outcome)} /></Badge>
            </span>
          </li>
        ))}
      </ol>
    </details>
  );
}
