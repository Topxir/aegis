import { defineConfig } from 'vite';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = import.meta.dirname;

// index.html and ru/index.html are stubs. Both are filled from src/page.html
// with the strings of their language, so the markup exists only once.
function pages() {
  return {
    name: 'aegis-pages',
    transformIndexHtml: {
      order: 'pre',
      handler(html) {
        const lang = html.match(/<!--page:(\w+)-->/)?.[1];
        if (!lang) return html;
        const copy = JSON.parse(readFileSync(resolve(root, `src/copy.${lang}.json`), 'utf8'));
        const page = readFileSync(resolve(root, 'src/page.html'), 'utf8');
        return page.replace(/\{\{(\w+)\}\}/g, (_, key) => {
          if (!(key in copy)) throw new Error(`copy.${lang}.json has no "${key}"`);
          return copy[key];
        });
      },
    },
    handleHotUpdate({ file, server }) {
      if (/src[\\/](page\.html|copy\.\w+\.json)$/.test(file)) server.ws.send({ type: 'full-reload' });
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [pages()],
  build: {
    target: 'es2022',
    chunkSizeWarningLimit: 700,
    rollupOptions: { input: { en: resolve(root, 'index.html'), ru: resolve(root, 'ru/index.html') } },
  },
});
