import type { GatewayConfig } from './config';
import { logger } from './logger';

export const TRUST_PROXY_WARNING =
  'TRUST_PROXY_HOPS > 0: ensure a proxy overwrites X-Forwarded-For, otherwise AUTH_FAIL_* limits can be bypassed';

export function warnIfTrustProxy(
  config: Pick<GatewayConfig, 'trustProxyHops'>,
  log: (fields: Record<string, unknown>, msg: string) => void = (fields, msg) => logger.warn(fields, msg),
): void {
  if (config.trustProxyHops > 0) {
    log({ trustProxyHops: config.trustProxyHops }, TRUST_PROXY_WARNING);
  }
}
