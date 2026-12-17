import type { SessionOptions } from 'iron-session';

export interface SessionData {
  authenticated: boolean;
}

export const sessionOptions: SessionOptions = {
  password: process.env.SESSION_PASSWORD ?? 'dev-only-password-change-in-production',
  cookieName: 'agentgate_session',
  cookieOptions: {
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    httpOnly: true,
    maxAge: 60 * 60 * 8,
  },
};
