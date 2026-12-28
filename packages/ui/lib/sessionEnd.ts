import { hardNavigate } from './hardNavigate';
import { signInUrl } from './nextPath';

/**
 * The browser's sign-in has ended: one of the UI's own API routes answered
 * 401 UNAUTHENTICATED. Nothing else counts, in particular not the gateway
 * refusing the UI's APPROVER_TOKEN (the proxy turns that into 502
 * GATEWAY_AUTH_FAILED). Once set, it stays set until the page is reloaded
 * (sign-in is a full page load), polling pauses, and the app says so.
 */
export function isSessionEndAnswer(status: number, code: string | null): boolean {
  return status === 401 && code === 'UNAUTHENTICATED';
}

export type SessionDialog = 'closed' | 'open' | 'confirm-leave';
export interface SessionEndState { ended: boolean; dialog: SessionDialog }

const INITIAL: SessionEndState = { ended: false, dialog: 'closed' };
let state: SessionEndState = INITIAL;
const listeners = new Set<() => void>();
/** Panels with a typed rejection note that hasn't been sent. */
const unsentNotes = new Set<string>();

function set(next: SessionEndState) {
  if (next.ended === state.ended && next.dialog === state.dialog) return;
  state = next;
  for (const l of listeners) l();
}

export function isSessionEnded(): boolean {
  return state.ended;
}

/** Called on the UI's own 401 UNAUTHENTICATED. The first call opens the dialog. */
export function markSessionEnded(): void {
  if (!state.ended) set({ ended: true, dialog: 'open' });
}

export function closeSessionDialog(): void {
  set({ ...state, dialog: 'closed' });
}

export function setUnsentNote(key: string, unsent: boolean): void {
  if (unsent) unsentNotes.add(key); else unsentNotes.delete(key);
}

export function hasUnsentNote(): boolean {
  return unsentNotes.size > 0;
}

/** Leave for the sign-in page now, back to this page afterwards when allowed. */
export function goToSignIn(): void {
  hardNavigate(signInUrl(window.location.pathname));
}

/** Every "Sign in" button: asks first if a typed rejection note would be lost. */
export function requestSignIn(): void {
  if (hasUnsentNote()) set({ ended: true, dialog: 'confirm-leave' });
  else goToSignIn();
}

/** For useSessionEnd (lib/useSessionEnd.ts). No React here: server routes import this module through fetchJson. */
export function subscribeSessionEnd(l: () => void): () => void {
  listeners.add(l);
  return () => { listeners.delete(l); };
}

export function getSessionEndState(): SessionEndState {
  return state;
}

/**
 * How many session banners (each with its own Sign in) are on screen. While
 * one is, an error box outside a dialog can say "session ended" in one line
 * without its own Sign in: the banner's stays visible after the dialog closes.
 */
let bannersShown = 0;
const bannerListeners = new Set<() => void>();

/** Called by SessionEndedBanner while it is shown; returns the undo. */
export function showSessionBanner(): () => void {
  bannersShown += 1;
  for (const l of bannerListeners) l();
  return () => {
    bannersShown -= 1;
    for (const l of bannerListeners) l();
  };
}

export function isSessionBannerShown(): boolean {
  return bannersShown > 0;
}

export function subscribeSessionBanner(l: () => void): () => void {
  bannerListeners.add(l);
  return () => { bannerListeners.delete(l); };
}

export const SIGNED_IN_STATE: SessionEndState = INITIAL;

/** Tests only: back to signed in. */
export function resetSessionEndForTests(): void {
  unsentNotes.clear();
  set(INITIAL);
}
