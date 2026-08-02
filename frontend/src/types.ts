export interface User {
  id: string;
  username: string;
  email: string | null;
  role: 'admin' | 'team_lead' | 'developer';
  is_frozen: boolean;
  totp_enabled: boolean;
  oidcSub: string | null;
  created_at: string;
  masterSalt: string | null;
  authSalt: string | null;
  encryptedPrivateKey: string | null;
}

export interface AuthConfig {
  minPasswordLength: number;
  mfaRequired: boolean;
  rotationDays: number;
  sessionDurationMin: number;
  accessTokenTtlSec: number;
  iterations: number;
}

export interface SecretSummary {
  id: string;
  name: string;
  keyVersion: number;
  rotationDueAt: string | null;
  rotationDue: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface Secret extends SecretSummary {
  encryptedBlob: string;
}

export interface SharedSecret {
  id: string;
  secretId: string;
  ownerId: string;
  ownerUsername: string;
  encryptedBlob: string;
  createdAt: string;
}

export interface ShareRecipient {
  userId: string;
  username: string;
  createdAt: string;
}

export interface AdminUser {
  id: string;
  username: string;
  email: string | null;
  role: 'admin' | 'team_lead' | 'developer';
  totpEnabled: boolean;
  isFrozen: boolean;
  oidcSub: string | null;
  createdAt: string;
}

export interface Policy {
  key: string;
  value: number | boolean;
  updatedAt: string;
}

export interface AuditEntry {
  id: number;
  action: string;
  userId: string | null;
  ip: string | null;
  details: Record<string, unknown> | null;
  createdAt: string;
}
