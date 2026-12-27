import '@testing-library/jest-dom';
import { afterEach } from 'vitest';

// The session-ended flag is module state (it lasts until a page load in the
// app); start each test signed in. Imported lazily so a test file's own
// vi.mock (e.g. of hardNavigate) still applies to that module.
afterEach(async () => {
  const { resetSessionEndForTests } = await import('@/lib/sessionEnd');
  resetSessionEndForTests();
});
