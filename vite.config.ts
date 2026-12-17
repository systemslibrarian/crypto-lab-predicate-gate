// `defineConfig` comes from vitest/config so the `test` block typechecks under
// `tsc --noEmit` (Vite's own config type has no `test` key).
import { defineConfig, configDefaults } from 'vitest/config'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide'
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit'

export default defineConfig({
  // The real repo name. A wrong base 404s every asset under the Pages subpath.
  base: '/crypto-lab-predicate-gate/',
  plugins: [
    pyodideAssets(),
    pythonKit({
      directory: 'python',
      fileName: 'predicate-gate-python-kit.zip',
      prefix: 'predicate-gate-python-kit',
    }),
  ],
  build: { target: 'es2022', sourcemap: true },
  test: {
    // Keep Playwright specs out of Vitest (template section 1).
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
    testTimeout: 120_000,
  },
  preview: { port: 4688, strictPort: true },
})
