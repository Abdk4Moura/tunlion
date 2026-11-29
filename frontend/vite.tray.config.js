import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The tray body: the small page a desktop shell shows from its menu-bar or
// notification-area icon (macOS popover, Windows flyout, Linux dialog). It is
// NOT part of cli/dashboard-dist: the tunlion binary must not grow, so this
// builds to its own directory (frontend/dist-tray) for a desktop shell to
// bundle.
//
// It runs on Preact through preact/compat (the same JSX at a fraction of
// React's size), imports only api.js and model.js from the dashboard, and
// keeps the dashboard's rules: one JS file and one CSS file with fixed names,
// no CDN, no fonts (system stacks), so it runs under
// `default-src 'none'; script-src 'self'`.
export default defineConfig({
  plugins: [react()],
  publicDir: false,
  base: './',
  resolve: {
    alias: [
      { find: /^react-dom\/client$/, replacement: 'preact/compat/client' },
      { find: /^react-dom$/, replacement: 'preact/compat' },
      { find: /^react\/jsx-runtime$/, replacement: 'preact/jsx-runtime' },
      { find: /^react\/jsx-dev-runtime$/, replacement: 'preact/jsx-dev-runtime' },
      { find: /^react$/, replacement: 'preact/compat' },
    ],
  },
  build: {
    outDir: 'dist-tray',
    emptyOutDir: true,
    modulePreload: false,
    cssCodeSplit: false,
    sourcemap: false,
    rollupOptions: {
      input: 'tray.html',
      output: {
        entryFileNames: 'tray.js',
        chunkFileNames: 'tray-[name].js',
        assetFileNames: (info) => (info.name && info.name.endsWith('.css') ? 'tray.css' : '[name][extname]'),
        inlineDynamicImports: true,
      },
    },
  },
})
