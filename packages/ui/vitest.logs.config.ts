import { defineConfig } from 'vitest/config';

// npm run test:logs — black-box check of the built UI server's output
// (needs `npm run build` first). Kept out of `npm test`.
export default defineConfig({
  test: {
    environment: 'node',
    include: ['logs/**/*.logtest.ts'],
    testTimeout: 60_000,
    hookTimeout: 90_000,
  },
});
