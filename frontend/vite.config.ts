import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    // The FastAPI backend runs on :8000. All /api calls in dev are
    // proxied there so the frontend can use relative paths.
    proxy: {
      '/api': 'http://localhost:8000',
    },
  },
})
