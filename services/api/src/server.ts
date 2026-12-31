import 'dotenv/config';
import { createFastifyApp } from './app';
import { createSupabaseTokenVerifier } from './verifySupabaseToken';

const port = Number(process.env.API_PORT || 4000);
const host = process.env.API_HOST || '0.0.0.0';

async function main() {
  const app = await createFastifyApp({ verifyToken: createSupabaseTokenVerifier() });
  await app.listen({ port, host });
  console.log(`[services/api] Fastify listening on http://${host}:${port}`);
}

main().catch((err) => {
  console.error('[services/api] Failed to start:', err);
  process.exit(1);
});
