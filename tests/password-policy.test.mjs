import { expect, test } from 'vitest';
import { isStrongPassword, NEW_PASSWORD_ATTRS } from '../src/password-policy.mjs';

const pattern = new RegExp(`^(?:${NEW_PASSWORD_ATTRS.match(/pattern="([^"]+)"/)[1]})$`, 'v');
test.each([
  ['Abcd12!?', true], ['abcD123。', true], ['abcD123$', true], ['abcD123_', true],
  ['A1!' + 'a'.repeat(253), true], ['A1!' + 'a'.repeat(254), false], ['Abc12!?', false],
  ['abcd123!', false], ['ABCD123!', false], ['Abcdefg!', false], ['Abcdef12', false],
  ['Abc1234 ', false], ['Abc1234中', false], ['Abcd12!?\n', false],
])('enforces the same password rules in HTML and server validation (case %#)', (value, expected) => {
  expect(isStrongPassword(value)).toBe(expected);
  expect(pattern.test(value)).toBe(expected);
});
