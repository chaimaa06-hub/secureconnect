import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import tailwind from '@tailwindcss/vite';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', 'SC_');
  const target = env.SC_DEV_BACKEND || 'http://localhost:3000';
  return {
    plugins: [react(), tailwind()],
    server: { proxy: { '/api': target, '/verify': target, '/reset': target, '/ws': { target, ws: true } } },
  };
});
