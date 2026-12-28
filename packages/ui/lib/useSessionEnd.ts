'use client';

import { useSyncExternalStore } from 'react';
import {
  getSessionEndState, isSessionBannerShown, SIGNED_IN_STATE, subscribeSessionBanner, subscribeSessionEnd, type SessionEndState,
} from './sessionEnd';

/** Whether the session has ended, and the session dialog's state. */
export function useSessionEnd(): SessionEndState {
  return useSyncExternalStore(subscribeSessionEnd, getSessionEndState, () => SIGNED_IN_STATE);
}

/** Whether a session banner, with its Sign in, is on screen. */
export function useSessionBannerShown(): boolean {
  return useSyncExternalStore(subscribeSessionBanner, isSessionBannerShown, () => false);
}
