'use client';

import { useSyncExternalStore } from 'react';
import { getSessionEndState, SIGNED_IN_STATE, subscribeSessionEnd, type SessionEndState } from './sessionEnd';

/** Whether the session has ended, and the session dialog's state. */
export function useSessionEnd(): SessionEndState {
  return useSyncExternalStore(subscribeSessionEnd, getSessionEndState, () => SIGNED_IN_STATE);
}
