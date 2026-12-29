/**
 * A file path we put in SafeMessageError details ourselves, e.g. the path in
 * AGENT_TOKEN_FILE. Paths are logged under their own rule (safePath in
 * serializeError): bounded length, control and invisible formatting
 * characters replaced, spaces and other ordinary path characters kept. Only
 * values wrapped with loggedPath() get this rule; every other detail value
 * must still be a short plain value.
 */
export class LoggedPath {
  constructor(readonly value: string) {}
}

export function loggedPath(path: string): LoggedPath {
  return new LoggedPath(path);
}

export type DetailValue = string | number | boolean | LoggedPath;

/**
 * An error whose message we wrote and which never quotes input, data or
 * configuration values. Only these messages reach the logs (serializeError);
 * every other error is logged by name, code and stack frames.
 *
 * Put a value that helps diagnosis in `details`, never in the message. Only
 * short, plain values are logged from it (see serializeError): numbers,
 * booleans, and strings made of letters, digits and `._:/-`, such as key IDs,
 * tool names and error codes, plus file paths wrapped with loggedPath().
 */
export class SafeMessageError extends Error {
  readonly details?: Readonly<Record<string, DetailValue>>;

  constructor(message: string, details?: Record<string, DetailValue>) {
    super(message);
    this.name = 'SafeMessageError';
    if (details) this.details = Object.freeze({ ...details });
  }
}
