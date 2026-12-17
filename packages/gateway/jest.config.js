module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/test'],
  moduleNameMapper: { '^@gateway/(.*)$': '<rootDir>/src/$1' },
  setupFiles: ['<rootDir>/test/jestSetup.ts'],
};
