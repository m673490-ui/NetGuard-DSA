import serverless from 'serverless-http';
import { createApiApp } from '../../src/app.js';

const app = createApiApp({ enableSse: false });

export const handler = serverless(app, {
  binary: ['application/octet-stream'],
});
