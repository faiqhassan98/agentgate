import { loadConfig } from './config';
import { createApp } from './app';

let config;
try {
  config = loadConfig();
} catch (err) {
  console.error('Fatal: cannot start gateway —', (err as Error).message);
  process.exit(1);
}

const app = createApp(config);
const port = Number(process.env.PORT ?? 3000);

app.listen(port, () => {
  console.log(`agentgate listening on :${port}`);
});
