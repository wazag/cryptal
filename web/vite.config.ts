/// <reference types="vitest" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  base: '/',
  // Dev server proxies the daemon API so `npm run dev` (hot-reload) works against
  // a running daemon. Edit the target if the daemon is not on :8443.
  server: {
    proxy: {
      '/v1': {
        target: 'http://127.0.0.1:8443',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    target: 'es2022',
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test-setup.ts'],
  },
});
