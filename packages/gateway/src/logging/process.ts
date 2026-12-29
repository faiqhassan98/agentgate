import type { Logger } from 'pino';

/**
 * Output that would otherwise bypass the logger: Node prints uncaught
 * exceptions, unhandled rejections and process warnings to stderr with their
 * full message. These handlers log them through the error serializer instead.
 *
 * - uncaughtException / unhandledRejection: logged as fatal, then exit 1.
 * - warning: Node's own stderr printer is removed; warnings are logged by name
 *   and code (a warning's text can carry anything its emitter put in it).
 *
 * Returns a function that removes the handlers (tests).
 */
export function installProcessHandlers(
  log: Logger,
  exit: (code: number) => void = (code) => process.exit(code),
): () => void {
  const onException = (err: unknown, origin: string) => {
    log.fatal({ err, origin }, 'uncaught exception; exiting');
    exit(1);
  };
  const onRejection = (reason: unknown) => {
    log.fatal({ err: reason }, 'unhandled promise rejection; exiting');
    exit(1);
  };
  const onWarning = (warning: Error) => {
    log.warn({ err: warning }, 'process warning');
  };

  const previousWarningListeners = process.listeners('warning');
  process.removeAllListeners('warning');
  process.on('uncaughtException', onException);
  process.on('unhandledRejection', onRejection);
  process.on('warning', onWarning);

  return () => {
    process.removeListener('uncaughtException', onException);
    process.removeListener('unhandledRejection', onRejection);
    process.removeListener('warning', onWarning);
    for (const l of previousWarningListeners) process.on('warning', l);
  };
}
