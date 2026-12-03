import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': { target: process.env.ONX_API ?? 'http://localhost:8000', changeOrigin: true, ws: true },
    },
  },
  build: { chunkSizeWarningLimit: 2500 },
})
