import { createHash } from 'crypto';
import { config } from './config';

const encoder = new TextEncoder();

function base64UrlEncode(buf: Uint8Array): string {
  return Buffer.from(buf).toString('base64url');
}

function base64UrlDecode(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, 'base64url'));
}

export function sha256B64url(input: string | Uint8Array): string {
  return createHash('sha256').update(input).digest('base64url');
}

export interface PkcePair {
  verifier: string;
  challenge: string;
}

export function generatePkce(): PkcePair {
  const verifier = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
  return { verifier, challenge: sha256B64url(verifier) };
}

export function randomToken(bytes = 24): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString('base64url');
}

export function buildAuthorizeUrl(opts: {
  state: string;
  nonce: string;
  codeChallenge: string;
  redirectUri: string;
}): string {
  const params = new URLSearchParams({
    client_id: config.keycloakClientId,
    response_type: 'code',
    scope: 'openid profile email',
    redirect_uri: opts.redirectUri,
    state: opts.state,
    nonce: opts.nonce,
    code_challenge: opts.codeChallenge,
    code_challenge_method: 'S256',
  });
  return `${config.keycloakExternalIssuer}/protocol/openid-connect/auth?${params.toString()}`;
}

export interface OidcTokenResponse {
  idToken: string;
  accessToken: string;
  refreshToken?: string;
}

export async function exchangeCode(
  code: string,
  codeVerifier: string,
  redirectUri: string
): Promise<OidcTokenResponse> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: config.keycloakClientId,
    code,
    redirect_uri: redirectUri,
    code_verifier: codeVerifier,
  });
  const res = await fetch(`${config.keycloakIssuer}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`token_exchange_failed:${res.status}:${text.slice(0, 200)}`);
  }
  const json = (await res.json()) as {
    id_token: string;
    access_token: string;
    refresh_token?: string;
  };
  return {
    idToken: json.id_token,
    accessToken: json.access_token,
    refreshToken: json.refresh_token,
  };
}

interface Jwks {
  keys: Array<{ kid?: string; kty: string; n: string; e: string }>;
}

let jwksCache: { fetchedAt: number; jwks: Jwks } | null = null;

async function getJwks(): Promise<Jwks> {
  if (jwksCache && Date.now() - jwksCache.fetchedAt < 5 * 60_000) {
    return jwksCache.jwks;
  }
  const res = await fetch(config.keycloakJwksUrl);
  if (!res.ok) throw new Error(`jwks_fetch_failed:${res.status}`);
  const jwks = (await res.json()) as Jwks;
  jwksCache = { fetchedAt: Date.now(), jwks };
  return jwks;
}

export interface IdTokenClaims {
  sub: string;
  iss: string;
  aud: string | string[];
  nonce?: string;
  exp?: number;
  preferred_username?: string;
  email?: string;
  email_verified?: boolean;
}

function decodePart(s: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(base64UrlDecode(s)).toString('utf8'));
}

export async function verifyIdToken(idToken: string, expectedNonce: string): Promise<IdTokenClaims> {
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new Error('malformed_id_token');
  const [h, p, sig] = parts as [string, string, string];

  const header = decodePart(h) as { alg?: string; kid?: string };
  const claims = decodePart(p) as unknown as IdTokenClaims;
  if (header.alg !== 'RS256') throw new Error('unexpected_id_token_alg');

  const jwks = await getJwks();
  const key = jwks.keys.find((k) => k.kid === header.kid) ?? jwks.keys[0];
  if (!key) throw new Error('jwks_key_missing');

  const jwk = { kty: key.kty, n: key.n, e: key.e, alg: 'RS256', ext: true };
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const valid = await crypto.subtle.verify(
    { name: 'RSASSA-PKCS1-v1_5' },
    publicKey,
    base64UrlDecode(sig),
    encoder.encode(`${h}.${p}`)
  );
  if (!valid) throw new Error('id_token_signature_invalid');

  if (claims.iss !== config.keycloakExternalIssuer) throw new Error('id_token_iss_mismatch');
  const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!auds.includes(config.keycloakClientId)) throw new Error('id_token_aud_mismatch');
  if (claims.nonce !== expectedNonce) throw new Error('id_token_nonce_mismatch');
  if (typeof claims.exp === 'number' && claims.exp * 1000 < Date.now()) throw new Error('id_token_expired');
  if (!claims.sub) throw new Error('id_token_missing_sub');

  return claims;
}

export function safeUsername(claims: IdTokenClaims): string {
  const local = claims.preferred_username?.toLowerCase() ?? claims.email?.split('@')[0] ?? 'user';
  return `oidc.${local.replace(/[^a-z0-9._-]/g, '') || 'user'}`;
}
