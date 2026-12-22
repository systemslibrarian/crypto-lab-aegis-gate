import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'aegis-gate-python-kit.zip', prefix: 'aegis-gate-python-kit' }),
  ],
  base: '/crypto-lab-aegis-gate/',
  build: { target: 'es2022' },
});