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
          ? 'bg-green-100 dark:bg-green-900/30 text-[#166534] dark:text-[#4ade80]'
          : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400'
      }`}>
        {String(value)}
      </span>
    );
  }
  if (type === 'object' || (typeof value === 'object' && value !== null)) {
    return (
      <details className="mt-1">
        <summary className="text-xs text-zinc-500 dark:text-zinc-400 cursor-pointer">
          {'{...}'}
        </summary>
        <pre className="mt-1 text-xs font-mono text-zinc-800 dark:text-zinc-200 bg-zinc-50 dark:bg-zinc-800 rounded p-2 overflow-x-auto">
          {JSON.stringify(value, null, 2)}
        </pre>
      </details>
    );
  }
  return (
    <span className="text-zinc-800 dark:text-zinc-200 text-sm font-mono">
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
              <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400 font-mono">
                {key}
              </span>
              {isUnrecognized && (
                <span className="inline-block rounded px-1.5 py-0.5 text-xs font-medium bg-amber-100 dark:bg-amber-900/30 text-[#92400e] dark:text-[#fbbf24]">
                  unrecognized field
                </span>
              )}
              {fieldDef?.description && (
                <span className="text-xs text-zinc-400 dark:text-zinc-500">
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
