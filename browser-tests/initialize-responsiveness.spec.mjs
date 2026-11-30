import { test, expect } from '@playwright/test';

for (const [label, button] of [['normal motion', 'INITIALIZE'], ['reduced motion', 'SKIP']]) {
  test(label + ': boot reaches a responsive command prompt', async ({ page }) => {
    await page.goto('/app/');
    await page.getByRole('button', { name: button, exact: true }).click();
    const input = page.locator('#para11ax-command-input');
    await expect(input).toBeVisible({ timeout: 23000 });
    await expect(page.locator('#boot-panel')).toBeHidden();
    await input.fill('help');
    await input.press('Enter');
    await expect(page.locator('.shell-scrollback')).toContainText('PARA11AX COMMAND INDEX', { timeout: 5000 });
    await expect(input).toBeEnabled();
    await input.fill('help');
    await input.press('Enter');
    await expect(page.locator('.shell-scrollback').getByText('analyst@para11ax:~$ help', {exact:true})).toHaveCount(2, {timeout:5000});
  });
}
