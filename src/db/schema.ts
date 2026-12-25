import { bigint, boolean, integer, pgTable, serial, text, timestamp } from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  username: text('username').notNull().unique(),
  displayName: text('display_name').notNull(),
  email: text('email').notNull().unique(),
  role: text('role').notNull().default('Viewer'),
  provider: text('provider').notNull().default('password'),
  approved: boolean('approved').notNull().default(false),
  passwordSalt: text('password_salt'),
  passwordHash: text('password_hash'),
  failedAttempts: integer('failed_attempts').notNull().default(0),
  lockedUntil: timestamp('locked_until', { withTimezone: true }),
  avatarUrl: text('avatar_url'),
  lastLoginAt: timestamp('last_login_at', { withTimezone: true }),
  lastLoginDevice: text('last_login_device'),
  lastLoginPortal: text('last_login_portal'),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

export const loginSessions = pgTable('login_sessions', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  tokenHash: text('token_hash').notNull().unique(),
  deviceLabel: text('device_label'),
  userAgent: text('user_agent'),
  portal: text('portal').notNull().default('viewer'),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const authAuditLogs = pgTable('auth_audit_logs', {
  id: serial('id').primaryKey(),
  userId: integer('user_id').references(() => users.id, { onDelete: 'set null' }),
  actor: text('actor').notNull(),
  eventType: text('event_type').notNull(),
  portal: text('portal'),
  deviceInfo: text('device_info'),
  ipAddress: text('ip_address'),
  details: text('details'),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const captureSessions = pgTable('capture_sessions', {
  id: serial('id').primaryKey(),
  userId: integer('user_id').references(() => users.id, { onDelete: 'set null' }),
  ownerUsername: text('owner_username').notNull(),
  sourceType: text('source_type').notNull(), // 'Simulation' | 'LiveCapture' | 'CsvImport'
  scenarioName: text('scenario_name').notNull(),
  sourceIp: text('source_ip'),
  targetIp: text('target_ip'),
  speedProfile: text('speed_profile'),
  status: text('status').notNull().default('Running'), // 'Running' | 'Completed' | 'Stopped'
  packetCount: integer('packet_count').notNull().default(0),
  byteCount: bigint('byte_count', { mode: 'number' }).notNull().default(0),
  alertCount: integer('alert_count').notNull().default(0),
  notes: text('notes'),
  startedAt: timestamp('started_at', { withTimezone: true }).defaultNow().notNull(),
  completedAt: timestamp('completed_at', { withTimezone: true }),
});

export const trafficRecords = pgTable('traffic_records', {
  id: serial('id').primaryKey(),
  sessionId: integer('session_id')
    .references(() => captureSessions.id, { onDelete: 'cascade' })
    .notNull(),
  packetId: text('packet_id').notNull(),
  timestampMs: bigint('timestamp_ms', { mode: 'number' }).notNull(),
  sourceIp: text('source_ip').notNull(),
  destinationIp: text('destination_ip').notNull(),
  sourcePort: integer('source_port').notNull(),
  destinationPort: integer('destination_port').notNull(),
  protocol: text('protocol').notNull(),
  ipVersion: text('ip_version').notNull(),
  packetSize: integer('packet_size').notNull(),
  direction: text('direction').notNull(),
  sourceType: text('source_type').notNull(),
  tcpFlags: text('tcp_flags'),
  label: text('label'),
  vlanId: integer('vlan_id'),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const savedAlerts = pgTable('saved_alerts', {
  id: serial('id').primaryKey(),
  sessionId: integer('session_id').references(() => captureSessions.id, { onDelete: 'set null' }),
  alertKey: text('alert_key').notNull().unique(),
  severity: text('severity').notNull(),
  scenario: text('scenario').notNull(),
  sourceIp: text('source_ip').notNull(),
  destinationIp: text('destination_ip').notNull(),
  engines: text('engines').notNull(),
  confidence: integer('confidence').notNull().default(0),
  status: text('status').notNull().default('New'),
  assignee: text('assignee'),
  updatedBy: text('updated_by'),
  explanation: text('explanation'),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

export const alertComments = pgTable('alert_comments', {
  id: serial('id').primaryKey(),
  alertKey: text('alert_key').notNull(),
  author: text('author').notNull(),
  authorRole: text('author_role').notNull().default('Viewer'),
  body: text('body').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const blockedIps = pgTable('blocked_ips', {
  id: serial('id').primaryKey(),
  ipOrCidr: text('ip_or_cidr').notNull().unique(),
  direction: text('direction').notNull().default('Inbound'), // 'Inbound' | 'Outbound' | 'Both'
  severity: text('severity').notNull().default('High'),
  reason: text('reason').notNull(),
  createdBy: text('created_by').notNull(),
  active: boolean('active').notNull().default(true),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});
