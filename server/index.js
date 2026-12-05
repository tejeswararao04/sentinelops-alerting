import { createApp, ensureServices } from './app.js';
import { config } from './config.js';

const app = createApp();
const server = app.listen(config.port, () => {
  console.log(`[sentinelops] listening on http://localhost:${config.port}`);
});

try {
  const services = await ensureServices();
  console.log(`[sentinelops] storage=${services.storage} demoMode=${config.demoMode} adminToken=${config.adminToken === 'dev-admin-token' ? 'dev-admin-token (change in production)' : 'configured'}`);
  if (config.demoMode) {
    console.log(`[sentinelops] demo API keys: acme=${config.demoKeys.acme} globex=${config.demoKeys.globex} initech=${config.demoKeys.initech}`);
  }
  if (!config.isVercel) {
    const timer = setInterval(() => {
      services.maintenance.run({ budgetMs: config.maintenance.localBudgetMs }).catch((error) => {
        console.error('[maintenance]', error?.message || error);
      });
    }, config.maintenance.localIntervalMs);
    timer.unref();
  }
} catch (error) {
  console.error('[sentinelops] bootstrap failed:', error);
}

function shutdown() {
  server.close(() => process.exit(0));
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
