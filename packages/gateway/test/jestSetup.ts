// Default environment for all test files. Individual tests that exercise
// executor boot guards override these values themselves via process.env
// or their own setEnv helpers.
process.env['EXECUTOR_ENABLED'] = 'false';
