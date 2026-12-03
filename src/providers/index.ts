export interface ProviderEnv { GITHUB_CLIENT_ID?: string; GITHUB_CLIENT_SECRET?: string }
export interface ExternalProfile { subject: string; email?: string; nickname?: string }
export interface IdentityProvider {
  id: string;
  label: string;
  enabled(env: ProviderEnv): boolean;
  authorize(env: ProviderEnv, callback: string, state: string, mode?: 'recovery'): string;
  exchange(env: ProviderEnv, callback: string, code: string, mode?: 'recovery'): Promise<ExternalProfile>;
}
import { github } from './github';
// Register additional providers here. Each adapter owns its upstream protocol.
export const providers: ReadonlyMap<string, IdentityProvider> = new Map([[github.id, github]]);
