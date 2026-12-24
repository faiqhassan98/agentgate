import { type JSX } from 'react';

interface JSONSchema {
  type?: string;
  properties?: Record<string, { type?: string; description?: string }>;
}

interface Props {
  schema: JSONSchema;
  payload: Record<string, unknown>;
}

function renderValue(value: unknown, type: string | undefined): JSX.Element {
  if (type === 'boolean' || typeof value === 'boolean') {
    return (
      <span className={`inline-block rounded px-1.5 py-0.5 text-xs font-medium font-mono ${
        value
          ? 'bg-success/10 text-success'
          : 'bg-surface-2 text-fg-muted'
      }`}>
        {String(value)}
      </span>
    );
  }
  if (type === 'object' || (typeof value === 'object' && value !== null)) {
    return (
      <details className="mt-1">
        <summary className="cursor-pointer rounded text-xs text-fg-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">
          {'{...}'}
        </summary>
        <pre className="mt-1 overflow-x-auto rounded bg-surface-2 p-2 font-mono text-xs text-fg">
          {JSON.stringify(value, null, 2)}
        </pre>
      </details>
    );
  }
  return (
    <span className="font-mono text-sm text-fg">
      {String(value ?? '')}
    </span>
  );
}

export function SchemaFieldRenderer({ schema, payload }: Props) {
  const properties = schema.properties ?? {};

  return (
    <div className="space-y-3">
      {Object.entries(payload).map(([key, value]) => {
        const fieldDef = properties[key];
        const isUnrecognized = !fieldDef;

        return (
          <div key={key} className="flex flex-col gap-0.5">
            <div className="flex items-center gap-2">
              <span className="font-mono text-xs font-medium text-fg-muted">
                {key}
              </span>
              {isUnrecognized && (
                <span className="inline-block rounded bg-warning/10 px-1.5 py-0.5 text-xs font-medium text-warning">
                  unrecognized field
                </span>
              )}
              {fieldDef?.description && (
                <span className="text-xs text-fg-subtle">
                  {fieldDef.description}
                </span>
              )}
            </div>
            <div className="pl-2">
              {renderValue(value, fieldDef?.type)}
            </div>
          </div>
        );
      })}
    </div>
  );
}
