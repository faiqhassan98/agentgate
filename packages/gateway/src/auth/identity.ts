import type { Request } from 'express';
import type { GatewayConfig } from '../config';
import { checkToken } from '../config';

export type Role = 'agent' | 'approver';

export interface Identity {
  actorId: string;
  role: Role;
}

export interface IdentityProvider {
  identify(req: Request): Promise<Identity | null>;
  /**
   * When true, authenticate() will call gate.peekLimit() BEFORE identify() to
   * prevent invalid-token floods from amplifying into DB queries. Only set this
   * on providers whose identify() makes a DB call.
   */
  requiresPreAuthGate?: boolean;
}

function extractBearer(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7);
  return token.length > 0 ? token : null;
}

/**
 * Token-based identity provider backed by the two tokens in GatewayConfig.
 * Always evaluates both token checks to avoid timing side-channels.
 */
export class EnvTokenIdentityProvider implements IdentityProvider {
  constructor(private readonly config: GatewayConfig) {}

  async identify(req: Request): Promise<Identity | null> {
    const token = extractBearer(req);
    if (!token) return null;

    // Both checks run unconditionally to avoid timing side-channels.
    const isAgent    = checkToken(token, this.config.agentTokenHash);
    const isApprover = checkToken(token, this.config.approverTokenHash);

    if (isAgent)    return { actorId: this.config.agentId,    role: 'agent' };
    if (isApprover) return { actorId: this.config.approverId, role: 'approver' };
    return null;
  }
}
