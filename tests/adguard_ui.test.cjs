const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const html = fs.readFileSync('app/static/index.html', 'utf8');

test('DNS rewrites explicitly expose managed and unmanaged ownership states', () => {
  assert.match(html, /managed by Homelab Manager/);
  assert.match(html, /unmanaged/);
  assert.match(html, /confirm_unmanaged/);
});

test('DNS UI displays upstream failures and mutation errors without credentials', () => {
  assert.match(html, /AdGuard connection error:/);
  assert.match(html, /Rewrite was not updated:/);
  assert.match(html, /Rewrite was not deleted:/);
  assert.doesNotMatch(html, /ADGUARD_PASSWORD|Authorization/);
});

test('DNS UI presents ownership after successful edit and requires delete confirmation', () => {
  assert.match(html, /await loadDNS\(\)/);
  assert.match(html, /Delete this managed DNS rewrite\?/);
  assert.match(html, /This record is unmanaged\. Confirm deletion from AdGuard Home\?/);
});
