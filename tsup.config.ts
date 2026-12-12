import { mkdirSync, writeFileSync } from 'node:fs';
import type { Plugin } from 'esbuild';
import { defineConfig } from 'tsup';

function bundleMetafile(bundle: string): Plugin {
  return {
    name: 'bundle-metafile',
    setup(build) {
      build.onEnd(({ errors, metafile }) => {
        if (errors.length) return;
        if (!metafile) throw new Error(`Missing esbuild metafile for ${bundle}`);
        mkdirSync('.bundle-meta', { recursive: true });
        writeFileSync(`.bundle-meta/${bundle}.json`, JSON.stringify(metafile));
      });
    }
  };
}

export default defineConfig([
  { entry: { browser: 'src/browser.ts' }, format: ['esm'], platform: 'browser', dts: true, clean: true, outExtension: () => ({ js: '.mjs' }), noExternal: ['fast-xml-parser'], target: 'es2022', esbuildPlugins: [bundleMetafile('browser')] },
  { entry: { cli: 'src/cli/index.ts' }, format: ['esm'], platform: 'node', outExtension: () => ({ js: '.mjs' }), noExternal: ['fast-xml-parser'], banner: { js: '#!/usr/bin/env node' }, target: 'node22', esbuildPlugins: [bundleMetafile('cli')] }
]);
