import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// The passport reads the API of one node through the dev server.
const proxy = { '/api/v1/batches': process.env.API_URL ?? 'http://127.0.0.1:8080' };

export default defineConfig({
  plugins: [react()],
  server: { proxy },
  preview: { proxy },
});
