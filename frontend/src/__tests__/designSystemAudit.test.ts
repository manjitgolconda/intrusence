import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';

function collectSourceFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === '__tests__' || entry.name === 'test') continue;
      results.push(...collectSourceFiles(full));
    } else if (/\.(ts|tsx|css)$/.test(entry.name)) {
      results.push(full);
    }
  }
  return results;
}

describe('UI/UX 2.0 Design System Audit', () => {
  const srcRoot = path.resolve(__dirname, '..');

  it('defines all six official Intrusence brand colours in index.css', () => {
    const css = fs.readFileSync(path.join(srcRoot, 'index.css'), 'utf-8');
    expect(css).toContain('#351016');
    expect(css).toContain('#A52E36');
    expect(css).toContain('#E25454');
    expect(css).toContain('#FF806A');
    expect(css).toContain('#FFB29D');
    expect(css).toContain('#FFE5DE');
  });

  it('removes all legacy bright Netflix-red and pure-black colors from source files', () => {
    const forbidden = ['#E50914', '#FF3131', '#050505', '#080808'];
    const files = collectSourceFiles(srcRoot);
    const hits: string[] = [];
    for (const f of files) {
      const text = fs.readFileSync(f, 'utf-8');
      for (const hex of forbidden) {
        if (text.toUpperCase().includes(hex.toUpperCase())) {
          hits.push(`${path.relative(srcRoot, f)} contains ${hex}`);
        }
      }
    }
    expect(hits).toEqual([]);
  });

  it('uses semantic green for healthy backend online indicator in Layout.tsx', () => {
    const layout = fs.readFileSync(path.join(srcRoot, 'components', 'Layout.tsx'), 'utf-8');
    expect(layout).toContain("systemStatus ? 'var(--success)' : 'var(--danger)'");
  });
});
