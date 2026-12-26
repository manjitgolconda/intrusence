import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import fs from 'node:fs';
import path from 'node:path';
import DeveloperWatermark from '../components/ui/DeveloperWatermark';
import {
  DEVELOPERS,
  PLATFORM_NAME,
  PLATFORM_SUBTITLE,
  WATERMARK_TEXT,
} from '../config/branding';
import LoginPage from '../pages/Login';
import { AuthProvider } from '../context/AuthContext';

const EXPECTED_DEVS = [
  'Manjit Golconda',
  'G. Andrew',
  'T. Vinod Kumar',
  'E. Manikanth Reddy',
];

function assertExactOrderedNames(text: string) {
  let prevIdx = -1;
  for (const name of EXPECTED_DEVS) {
    const idx = text.indexOf(name);
    expect(idx, `Expected developer name "${name}"`).toBeGreaterThan(prevIdx);
    prevIdx = idx;
  }
}

describe('Developer Credit & Watermark System', () => {
  it('defines canonical ordered developer names and watermark text', () => {
    expect([...DEVELOPERS]).toEqual(EXPECTED_DEVS);
    expect(WATERMARK_TEXT).toBe(
      'Powered by Manjit Golconda · G. Andrew · T. Vinod Kumar · E. Manikanth Reddy'
    );
  });

  it('renders footer variant with exact ordered names and accessible role', () => {
    render(<DeveloperWatermark />);
    const footer = screen.getByTestId('developer-watermark');
    expect(footer.getAttribute('role')).toBe('contentinfo');
    expect(footer.getAttribute('title')).toBe(WATERMARK_TEXT);
    expect(footer.textContent).toContain('Powered by');
    assertExactOrderedNames(footer.textContent || '');
  });

  it('renders preview variant with report metadata and exact names', () => {
    render(
      <DeveloperWatermark
        variant="preview"
        reportId="INT-20261225-120000-ABCDEF"
        generatedAt="25 Dec 2026, 12:00:00 PM IST"
      />
    );
    const prev = screen.getByTestId('developer-watermark-preview');
    expect(prev.textContent).toContain('INT-20261225-120000-ABCDEF');
    assertExactOrderedNames(prev.textContent || '');
  });

  it('renders complete branding block on the Login page', () => {
    render(
      <MemoryRouter>
        <AuthProvider>
          <LoginPage />
        </AuthProvider>
      </MemoryRouter>
    );
    const loginWm = screen.getByTestId('developer-watermark-login');
    expect(loginWm.textContent).toContain(PLATFORM_NAME);
    expect(loginWm.textContent).toContain(PLATFORM_SUBTITLE);
    expect(loginWm.textContent).toContain('Powered by');
    assertExactOrderedNames(loginWm.textContent || '');
    const logo = screen.getByAltText('Intrusence') as HTMLImageElement;
    expect(logo.getAttribute('src')).toBe('/intrusence-logo.png');
  });

  it('mounts DeveloperWatermark inside shared Layout main container (non-fixed)', () => {
    const layoutPath = path.resolve(__dirname, '..', 'components', 'Layout.tsx');
    const layoutSrc = fs.readFileSync(layoutPath, 'utf-8');
    expect(layoutSrc).toContain("import DeveloperWatermark from './ui/DeveloperWatermark';");
    expect(layoutSrc).toContain('<DeveloperWatermark />');

    const wmPath = path.resolve(__dirname, '..', 'components', 'ui', 'DeveloperWatermark.tsx');
    const wmSrc = fs
      .readFileSync(wmPath, 'utf-8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\/.*$/gm, '');
    expect(wmSrc).not.toMatch(/\bfixed\b|\bsticky\b/);
  });
});
