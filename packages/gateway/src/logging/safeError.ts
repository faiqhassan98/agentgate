/**
 * An error whose message we wrote and which never quotes input, data or
 * configuration values. Only these messages reach the logs (serializeError);
 * every other error is logged by name, code and stack frames.
 *
 * Put a value that helps diagnosis in `details`, never in the message. Only
 * short, plain values are logged from it (see serializeError): numbers,
 * booleans, and strings made of letters, digits and `._:-`, such as key IDs,
 * tool names and error codes.
 */
export class SafeMessageError extends Error {
  readonly details?: Readonly<Record<string, string | number | boolean>>;

  constructor(message: string, details?: Record<string, string | number | boolean>) {
    super(message);
    this.name = 'SafeMessageError';
    if (details) this.details = Object.freeze({ ...details });
  }
}
