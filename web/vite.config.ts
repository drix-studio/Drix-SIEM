import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

const local = (path: string) => fileURLToPath(new URL(path, import.meta.url))

// The session cookie is Secure with a __Host- prefix, so the dev server needs
// https as well. It borrows the API's development certificate.
const cert = local('../secrets/api.crt')
const key = local('../secrets/api.key')
const https = existsSync(cert) ? { cert: readFileSync(cert), key: readFileSync(key) } : undefined

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { '@': local('./src') } },
  server: {
    https,
    proxy: {
      // Envoy from docker compose. `secure: false`: do not verify its certificate,
      // which our own CA signed. This only affects the local dev server.
      '/api': { target: 'https://127.0.0.1:8443', secure: false },
    },
  },
})
