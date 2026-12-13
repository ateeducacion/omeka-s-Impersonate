// End-to-end checks of the impersonation UI in a real browser. The disposable
// environment (test/Integration/docker-compose.yml) provides the blueprint
// users and the Spanish locale; E2E_DB_CONTAINER changes accounts as another
// administrator would during an impersonation.
import { test, expect } from '@playwright/test';
import { execFileSync } from 'node:child_process';

const dbContainer = process.env.E2E_DB_CONTAINER || 'impersonate-integration-mariadb-1';
const sql = (query) => execFileSync('docker', [
  'exec', dbContainer, 'mariadb', '-uomeka', '-pomeka', 'omeka', '-e', query,
]);
// The module's own strings, per locale. The disposable environment runs in
// Spanish (OMEKA_LOCALE=es), so these prove that the module's translation
// catalog is loaded; set E2E_LOCALE=en for an English instance.
const STRINGS = {
  es: {
    switchLabel: 'Suplantar a este usuario',
    impersonating: 'Estás suplantando a',
    returnToAdmin: 'Volver al administrador',
  },
  en: {
    switchLabel: 'Impersonate this user',
    impersonating: 'You are impersonating',
    returnToAdmin: 'Return to admin',
  },
};
const locale = process.env.E2E_LOCALE || 'es';
const text = STRINGS[locale];
if (!text) {
  throw new Error(`Unsupported E2E_LOCALE "${locale}"`);
}

let pageErrors;

test.beforeEach(async ({ page }) => {
  pageErrors = [];
  page.on('pageerror', (error) => pageErrors.push(error.message));
  await page.goto('/login');
  await page.fill('#email', 'admin@example.com');
  await page.fill('#password', 'password');
  await Promise.all([page.waitForURL('**/admin**'), page.click('#loginform [type=submit]')]);
});

test.afterEach(() => {
  sql("UPDATE user SET role = 'editor' WHERE email = 'editor@example.com'");
  expect(pageErrors, 'no JavaScript errors').toEqual([]);
});

const row = (page, email) => page.locator('table tbody tr')
  .filter({ has: page.locator('a', { hasText: new RegExp(`^${email.replace('.', '\\.')}`) }) });
const switchButtons = (page) => page.locator('button.impersonate-switch-button');

test(`switch controls are server-rendered, accessible and in ${locale}`, async ({ page }) => {
  await page.goto('/admin/user');
  await expect(switchButtons(page)).toHaveCount(5);
  await expect(page.locator('.impersonate-switch-link, .impersonate-post-form')).toHaveCount(0);
  await expect(row(page, 'admin@example.com').locator('button.impersonate-switch-button')).toHaveCount(0);
  for (const tr of await page.locator('table tbody tr').all()) {
    expect(await tr.locator('button.impersonate-switch-button').count()).toBeLessThanOrEqual(1);
  }

  // Every button, the first row's included, submits the start form, never
  // the batch form the user list sits in.
  for (const switchButton of await switchButtons(page).all()) {
    expect(await switchButton.evaluate((el) => el.form?.id)).toBe('impersonate-switch-form');
  }

  const button = row(page, 'editor@example.com').locator('button.impersonate-switch-button');
  await expect(button).toHaveAttribute('aria-label', text.switchLabel);
  await expect(button).toHaveAttribute('title', text.switchLabel);
});

test('keyboard start, banners on admin and public pages, return to admin', async ({ page }) => {
  await page.goto('/admin/user');
  await row(page, 'editor@example.com').locator('button.impersonate-switch-button').focus();
  await Promise.all([page.waitForURL((url) => url.pathname === '/admin'), page.keyboard.press('Enter')]);

  const banner = page.locator('.impersonate-banner');
  await expect(banner).toBeVisible();
  await expect(banner.locator('strong')).toHaveText(`${text.impersonating}:`);
  await expect(banner).toContainText(/:\s*editor\b/);
  await expect(banner.locator('.impersonate-banner__form button')).toHaveText(text.returnToAdmin);
  await page.goto('/admin/user');
  await expect(switchButtons(page)).toHaveCount(0);

  await page.goto('/s/demo');
  await expect(page.locator('.impersonate-banner')).toBeVisible();
  await Promise.all([
    page.waitForURL((url) => url.pathname === '/admin/user'),
    page.click('.impersonate-banner__form button'),
  ]);
  await expect(page.locator('.impersonate-banner')).toHaveCount(0);
  await expect(switchButtons(page)).toHaveCount(5);
});

test('a permission change during the impersonation signs out without restoring', async ({ page }) => {
  await page.goto('/admin/user');
  await Promise.all([
    page.waitForURL((url) => url.pathname === '/admin'),
    row(page, 'editor@example.com').locator('button.impersonate-switch-button').click(),
  ]);

  sql("UPDATE user SET role = 'global_admin' WHERE email = 'editor@example.com'");
  await page.goto('/admin/user');
  await expect(page).toHaveURL(/\/login$/);
  await page.goto('/admin');
  await expect(page).toHaveURL(/\/login$/);
});
