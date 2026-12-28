module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/test'],
  moduleNameMapper: { '^@gateway/(.*)$': '<rootDir>/src/$1' },
  setupFiles: ['<rootDir>/test/jestSetup.ts'],
  // Integration suites only: refuse unless TEST_DATABASE_URL is a marked,
  // throwaway test database. Unit runs need no database. See test/helpers/testDb.ts.
  globalSetup: '<rootDir>/test/helpers/globalSetup.ts',
  setupFilesAfterEnv: ['<rootDir>/test/helpers/integrationGuard.ts'],
};
