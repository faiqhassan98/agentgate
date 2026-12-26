import { type JSX } from 'react';
import { JsonText, SafeText } from '@/components/ui/SafeText';

interface JSONSchema {
  type?: string;
  properties?: Record<string, { type?: string; description?: string }>;
}

interface Props {
  schema: JSONSchema;
  payload: Record<string, unknown>;
  /** Mark fields the schema doesn't list (off for redacted audit payloads, which have no schema here). */
  flagUnknown?: boolean;
}

function renderValue(value: unknown, type: string | undefined): JSX.Element {
  if (type === 'boolean' || typeof value === 'boolean') {
    return (
      <span className={`rounded px-1 font-medium ${value ? 'bg-success/10 text-success' : 'bg-surface-2 text-fg-muted'}`}>
        <SafeText text={String(value)} />
      </span>
    );
  }
  if (type === 'object' || (typeof value === 'object' && value !== null)) {
    return (
      <details className="inline">
        <summary className="inline cursor-pointer rounded text-fg-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">
          {'{...}'}
        </summary>
        <pre className="mt-1 whitespace-pre-wrap break-all rounded bg-surface-2 p-2 text-fg">
          <JsonText value={value} />
        </pre>
      </details>
    );
  }
  // Redacted audit payloads replace sensitive values with an HMAC token.
  if (typeof value === 'string' && value.startsWith('hmac:')) {
    return (
      <span className="text-fg-muted">
        <SafeText text={value} /> <span data-masked className="rounded bg-surface-2 px-1 font-sans text-[11px] text-fg-muted">masked</span>
      </span>
    );
  }
  // Strings keep their line breaks (multiline); anything hidden is marked.
  if (typeof value === 'string') return <SafeText text={value} multiline className="text-fg" />;
  return <span className="text-fg">{String(value ?? '')}</span>;
}

/** Compact "key: value" rows, one per payload field, in payload order. */
export function SchemaFieldRenderer({ schema, payload, flagUnknown = true }: Props) {
  const properties = schema.properties ?? {};

  return (
    <dl data-payload-fields className="rounded-lg border border-line bg-canvas px-3 py-2.5 font-mono text-xs leading-relaxed">
      {Object.entries(payload).map(([key, value]) => {
        const fieldDef = properties[key];
        return (
          <div key={key} data-field={key} className="break-words [overflow-wrap:anywhere]">
            <dt className="inline text-fg-muted" title={fieldDef?.description}>
              <span><SafeText text={key} /></span>:
            </dt>{' '}
            <dd className="inline">
              {renderValue(value, fieldDef?.type)}
              {flagUnknown && !fieldDef && (
                <span className="ml-2 rounded bg-warning/10 px-1 font-sans text-[11px] font-medium text-warning">
                  unrecognized field
                </span>
              )}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}
