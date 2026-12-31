import { createClient } from '@supabase/supabase-js';
import { capRoleByTeam, resolveActiveOrgId, type ApiActorRole } from '../../../server/lib/serverSecurity';
import type { TenantActor } from './app';

/** Returns a Supabase-backed token verifier, or undefined (all requests rejected) if not configured. */
export function createSupabaseTokenVerifier() {
  const url = (process.env.SUPABASE_URL || '').trim();
  const key = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
  if (!url || !key) return undefined;
  const client = createClient(url, key);

  return async (token: string): Promise<TenantActor | null> => {
    const { data, error } = await client.auth.getUser(token);
    if (error || !data?.user) return null;
    const { data: profile } = await client
      .from('user_profiles')
      .select('role')
      .eq('user_id', data.user.id)
      .limit(1)
      .maybeSingle();
    const roles: ApiActorRole[] = ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'];
    const accountRole = roles.includes(profile?.role) ? (profile!.role as ApiActorRole) : 'VIEWER';
    return {
      userId: data.user.id,
      email: data.user.email || '',
      role: await capRoleByTeam(client, data.user.id, accountRole),
      orgId: (await resolveActiveOrgId(client, data.user.id)) || data.user.id,
    };
  };
}
