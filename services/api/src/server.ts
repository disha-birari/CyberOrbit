import { createFastifyApp } from './app';

const port = Number(process.env.API_PORT || 4000);
const host = process.env.API_HOST || '0.0.0.0';

async function main() {
  const app = await createFastifyApp();
  await app.listen({ port, host });
  console.log(`[services/api] Fastify listening on http://${host}:${port}`);
}

main().catch((err) => {
  console.error('[services/api] Failed to start:', err);
  process.exit(1);
});
