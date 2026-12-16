import fs from 'node:fs'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const BACKEND_ORIGIN = 'http://127.0.0.1:8080'

export default defineConfig({
  base: process.env.VITE_BASE_PATH || '/',
  root: fs.realpathSync(process.cwd()),
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': BACKEND_ORIGIN,
      '/v1': BACKEND_ORIGIN,
      '/mcp': BACKEND_ORIGIN,
      '/demo': BACKEND_ORIGIN,
      '/metrics': BACKEND_ORIGIN,
      '/healthz': BACKEND_ORIGIN,
      '/readyz': BACKEND_ORIGIN,
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules/lucide-react')) {
            return 'vendor-icons'
          }
          if (id.includes('node_modules/react') || id.includes('node_modules/react-dom')) {
            return 'vendor-react'
          }
          return undefined
        },
      },
    },
  },
})
