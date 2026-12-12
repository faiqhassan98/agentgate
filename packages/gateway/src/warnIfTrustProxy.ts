import type { GatewayConfig } from './config';

export function warnIfTrustProxy(
  config: Pick<GatewayConfig, 'trustProxyHops'>,
  log: (msg: string) => void = console.warn,
): void {
  if (config.trustProxyHops > 0) {
    log(JSON.stringify({
      level: 'warn',
      msg: 'TRUST_PROXY_HOPS > 0: ensure a proxy overwrites X-Forwarded-For, otherwise AUTH_FAIL_* limits can be bypassed',
      trustProxyHops: config.trustProxyHops,
    }));
  }
}
