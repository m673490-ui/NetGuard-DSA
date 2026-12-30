import fs from 'node:fs';
import path from 'node:path';
import { cert, getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';

const configUrl = new URL('../../firebase-applet-config.json', import.meta.url);
const cwdConfigPath = path.resolve(process.cwd(), 'firebase-applet-config.json');

let adminAuthInstance = null;

try {
  let adminApp = getApps().length ? getApp() : null;

  if (!adminApp) {
    const rawServiceAccount = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
    if (rawServiceAccount && rawServiceAccount.trim().startsWith('{')) {
      const creds = JSON.parse(rawServiceAccount);
      adminApp = initializeApp({
        credential: cert(creds),
        projectId: creds.project_id || process.env.FIREBASE_PROJECT_ID,
      });
    } else if (process.env.FIREBASE_PROJECT_ID) {
      adminApp = initializeApp({ projectId: process.env.FIREBASE_PROJECT_ID });
    } else {
      const configTarget = fs.existsSync(configUrl)
        ? configUrl
        : fs.existsSync(cwdConfigPath)
          ? cwdConfigPath
          : null;
      if (configTarget) {
        const firebaseConfig = JSON.parse(fs.readFileSync(configTarget, 'utf8'));
        if (firebaseConfig?.projectId) {
          adminApp = initializeApp({ projectId: firebaseConfig.projectId });
        }
      }
    }
  }

  if (adminApp) {
    adminAuthInstance = getAuth(adminApp);
  }
} catch (err) {
  console.warn('Firebase Admin initialization skipped:', err?.message || err);
}

export const adminAuth = adminAuthInstance;
