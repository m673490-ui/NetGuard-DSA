import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApiApp } from './src/app.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT ?? 3000);
const isProduction = process.env.NODE_ENV === 'production';

const app = createApiApp({ enableSse: true });

// ---------- Dev / Production Static Serving ----------
async function startServer() {
  if (!isProduction) {
    // HMR is disabled in the hosted preview iframe; serve a harmless no-op client so
    // the browser never attempts a failing port-24678 WebSocket connection.
    app.get('/@vite/client', (_req, res) => {
      res
        .type('application/javascript')
        .send(
          [
            'export function createHotContext(){return {accept(){},dispose(){},prune(){},invalidate(){},on(){},off(){},send(){},data:{}};};',
            'export function updateStyle(){};',
            'export function removeStyle(){};',
            'export function injectQuery(u){return u;};',
            'export const ErrorOverlay = class extends HTMLElement {};',
          ].join('\n')
        );
    });
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false, ws: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.use((req, res, next) => {
      if (req.path.startsWith('/api/')) {
        next();
        return;
      }
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`NetGuard server listening on port ${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start NetGuard server:', err);
  process.exit(1);
});
