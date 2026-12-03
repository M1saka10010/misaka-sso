export const PASSWORD_RULE = '密码须为 8–256 个字符，并包含大写字母（A–Z）、小写字母（a–z）、数字（0–9）和符号（如 !、@、#）。';

// HTML pattern uses the v flag and matches the entire input.
const pattern = String.raw`(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9])(?=.*[\p{P}\p{S}]).{8,256}`;
const strong = new RegExp(`^(?:${pattern})$`, 'u');

/** @param {unknown} password */
export function isStrongPassword(password) {
  return typeof password === 'string' && password.length <= 256 && strong.test(password);
}

export const NEW_PASSWORD_ATTRS = `autocomplete="new-password" minlength="8" maxlength="256" pattern="${pattern}" title="${PASSWORD_RULE}" required`;
