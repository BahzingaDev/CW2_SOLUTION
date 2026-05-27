import { defineConfig } from "vite";

export default defineConfig({
  server: {
    port: 5173,
    proxy: {
      "/register": "http://127.0.0.1:5000",
      "/login": "http://127.0.0.1:5000",
      "/password": "http://127.0.0.1:5000",
      "/mfa": "http://127.0.0.1:5000",
      "/notes": "http://127.0.0.1:5000",
      "/export": "http://127.0.0.1:5000",
      "/health": "http://127.0.0.1:5000",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
});
