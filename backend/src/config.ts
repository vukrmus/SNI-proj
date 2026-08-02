import 'dotenv/config';

export const config = {
  port: Number(process.env.PORT ?? 3000),
  databaseUrl:
    process.env.DATABASE_URL ??
    'postgres://vault:vault_dev_password@localhost:5432/vault',
  redisUrl: process.env.REDIS_URL ?? 'redis://localhost:6379',
  jwtSecret: process.env.JWT_SECRET ?? 'dev-only-change-me',
  accessTokenTtlSec: Number(process.env.ACCESS_TOKEN_TTL_SEC ?? 900),
  refreshTokenTtlSec: Number(process.env.REFRESH_TOKEN_TTL_SEC ?? 3600),
  cookieSecure: process.env.COOKIE_SECURE !== 'false',
  pbkdf2Iterations: Number(process.env.PBKDF2_ITERATIONS ?? 210_000),
  keycloakIssuer:
    process.env.KEYCLOAK_ISSUER ?? 'http://localhost:8081/realms/vault',
  keycloakExternalIssuer:
    process.env.KEYCLOAK_EXTERNAL_ISSUER ?? 'http://localhost:8081/realms/vault',
  keycloakJwksUrl:
    process.env.KEYCLOAK_JWKS_URL ??
    'http://localhost:8081/realms/vault/protocol/openid-connect/certs',
  keycloakClientId: process.env.KEYCLOAK_CLIENT_ID ?? 'vault-spa',
  appOrigin: process.env.APP_ORIGIN ?? 'http://localhost:5173',
};
