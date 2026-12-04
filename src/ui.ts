export const escape = (value: unknown) => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]!));

export function passwordStrength(inputId:string) {
  return '<div class="password-strength" id="password-strength" data-password-strength hidden><div class="password-strength-head"><span id="password-strength-label">密码强度</span><output id="password-strength-text" for="'+escape(inputId)+'" aria-live="polite">未输入</output></div><div class="password-strength-track" role="meter" aria-valuemin="0" aria-valuemax="5" aria-valuenow="0" aria-valuetext="未输入" aria-labelledby="password-strength-label"><span id="password-strength-bar"></span></div><ul class="password-rules" aria-label="密码规则"><li data-rule="length"><span>8–256 个字符</span><span class="rule-state">未验证</span></li><li data-rule="upper"><span>包含大写字母</span><span class="rule-state">未验证</span></li><li data-rule="lower"><span>包含小写字母</span><span class="rule-state">未验证</span></li><li data-rule="number"><span>包含数字</span><span class="rule-state">未验证</span></li><li data-rule="symbol"><span>包含符号</span><span class="rule-state">未验证</span></li></ul><p class="field-help">此处仅检查密码组成规则，请避免使用常见密码或个人信息。</p></div>';
}

const styles = `
:root {
  color-scheme: light;
  --bg: #f4f6f8;
  --surface: #fff;
  --text: #1f2937;
  --muted: #667085;
  --line: #e0e6ed;
  --blue: #2f5bcc;
  --blue-dark: #2448a5;
  --soft: #eef3ff;
  --success-bg: #edf8f1;
  --success-text: #21653f;
  --warning-bg: #fff5e9;
  --warning-text: #87501d;
  --danger: #a12f40;
  --danger-bg: #fff1f2;
  --radius: 10px;
}
* { box-sizing: border-box; scrollbar-width: thin; scrollbar-color: #b7c2d0 transparent; }
*::-webkit-scrollbar { width: 10px; height: 10px; }
*::-webkit-scrollbar-track { background: transparent; }
*::-webkit-scrollbar-thumb { background: #b7c2d0; border: 3px solid transparent; border-radius: 8px; background-clip: padding-box; }
*::-webkit-scrollbar-thumb:hover { background-color: #8e9bad; }
*::-webkit-scrollbar-corner { background: transparent; }
[hidden] { display: none !important; }
html { min-width: 320px; }
body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.65 -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif; }
a { color: var(--blue); text-decoration: none; }
a:hover { text-decoration: underline; }
button, input, select, textarea { font: inherit; }
button, a, input, select, textarea, summary { outline-offset: 3px; }
a:focus-visible, button:focus-visible, summary:focus-visible { outline: 3px solid var(--blue); }
input:focus-visible, select:focus-visible, textarea:focus-visible { outline: 2px solid var(--blue); outline-offset: 1px; }
main:focus { outline: none; }
h1, h2, h3, p { margin-top: 0; }
.brand { user-select: none; }
h1 { font-size: 26px; font-weight: 650; letter-spacing: -.3px; line-height: 1.35; margin-bottom: 6px; }
h2 { font-size: 17px; font-weight: 650; line-height: 1.45; margin-bottom: 16px; }
h3 { font-size: 15px; line-height: 1.45; }
p { overflow-wrap: anywhere; }
.muted, small { color: var(--muted); }
small { font-size: 12px; }
.mono, code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; overflow-wrap: anywhere; word-break: break-word; }
.visually-hidden { position: absolute !important; width: 1px !important; height: 1px !important; padding: 0 !important; margin: -1px !important; overflow: hidden !important; clip: rect(0, 0, 0, 0) !important; white-space: nowrap !important; border: 0 !important; }
.skip-link { position: absolute; left: -9999px; }
.skip-link:focus { left: 12px; top: 12px; z-index: 20; background: white; padding: 12px; border-radius: 8px; }

.sidebar { width: 220px; position: fixed; inset: 0 auto 0 0; overflow-y: auto; background: var(--surface); border-right: 1px solid var(--line); padding: 28px 16px; }
.brand { display: inline-flex; align-items: center; gap: 9px; color: var(--text); font-size: 20px; font-weight: 750; letter-spacing: -.45px; line-height: 1.2; }
.brand, .brand:hover { text-decoration: none; }
.brand-mark { position: relative; width: 27px; height: 27px; flex: 0 0 27px; border-radius: 8px; background: var(--blue); box-shadow: inset 0 0 0 1px rgb(255 255 255 / 20%); transition: background .15s, transform .15s; }
.brand-mark::before, .brand-mark::after { content: ""; position: absolute; left: 7px; width: 13px; height: 5px; border-radius: 3px; background: #fff; transform: skewY(-18deg); }
.brand-mark::before { top: 7px; }
.brand-mark::after { bottom: 7px; opacity: .72; }
.brand-text { min-width: 0; color: var(--text); overflow-wrap: anywhere; transition: color .15s; }
.brand:hover .brand-mark { background: var(--blue-dark); transform: translateY(-1px); }
.brand:hover .brand-text { color: var(--blue); }
.sidebar .brand { display: inline-flex; margin: 0 12px 32px; }
.sidebar nav { display: grid; gap: 4px; }
.sidebar nav a { display: block; padding: 10px 12px; border-radius: 7px; color: #4b5565; font-weight: 500; }
.sidebar nav a[aria-current="page"] { color: var(--blue); background: var(--soft); font-weight: 600; }
.sidebar nav a:hover { background: var(--bg); text-decoration: none; }
.sidebar nav .sidebar-account { margin-top: 20px; padding-top: 18px; border-top: 1px solid var(--line); border-radius: 0; }
.workspace { margin-left: 220px; min-width: 0; }
.topbar { min-height: 60px; border-bottom: 1px solid var(--line); background: var(--surface); padding: 12px 32px; display: flex; align-items: center; justify-content: space-between; gap: 16px; }
.topbar span { font-weight: 600; }
.topbar a { color: var(--muted); font-size: 13px; white-space: nowrap; }
.topbar a:hover { color: var(--blue); }
.content { max-width: 1280px; padding: 32px 32px 56px; margin: auto; min-width: 0; }
.page-header { display: flex; align-items: flex-start; justify-content: space-between; gap: 24px; margin-bottom: 24px; }
.page-header p { margin: 0; color: var(--muted); }
.page-actions, .form-actions, .pagination { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.page-actions { flex-shrink: 0; }

.panel, section { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); padding: 24px; margin-bottom: 20px; }
.panel section, section section { box-shadow: none; }
.button, button { display: inline-flex; align-items: center; justify-content: center; gap: 8px; min-height: 40px; padding: 9px 16px; border: 1px solid var(--blue); border-radius: 7px; background: var(--blue); color: #fff; font-weight: 600; font-size: 13px; cursor: pointer; line-height: 1.5; text-decoration: none; white-space: nowrap; transition: background .15s, border-color .15s; }
.button:hover, button:hover { background: var(--blue-dark); border-color: var(--blue-dark); text-decoration: none; }
.button.secondary, button.secondary, .secondary { background: var(--surface); color: #344054; border-color: #c7d0dd; }
.button.secondary:hover, button.secondary:hover, .secondary:hover { background: var(--bg); border-color: #98a4b3; }
.button.danger, button.danger, .danger { background: var(--surface); color: var(--danger); border-color: #d8a8b0; }
.button.danger:hover, button.danger:hover, .danger:hover { background: var(--danger-bg); border-color: #c78591; }
.button:disabled, button:disabled { cursor: not-allowed; opacity: .5; }
.button.small, button.small { min-height: 32px; padding: 5px 10px; font-size: 12px; }
.inline-edit { margin-left: 6px; padding: 2px 4px; font-size: 13px; vertical-align: baseline; }
.toolbar { display: flex; align-items: end; gap: 12px; flex-wrap: wrap; margin-bottom: 0; }
.toolbar label:first-child { flex: 1; min-width: 200px; }
.toolbar label { min-width: 130px; }
.toolbar input, .toolbar select { margin-bottom: 0; }
label, .field { display: block; font-weight: 550; font-size: 13px; }
input:not([type="hidden"]):not([type="checkbox"]), select, textarea { display: block; width: 100%; min-height: 38px; border: 1px solid #cbd2dc; border-radius: 6px; background: #fff; color: var(--text); padding: 8px 10px; margin-top: 6px; }
input:focus, textarea:focus, select:focus { border-color: var(--blue); }
select { cursor: pointer; }
input[type="file"] { padding: 6px; background: #fff; }
input[type="file"]::file-selector-button { margin-right: 10px; padding: 5px 9px; border: 1px solid var(--line); border-radius: 5px; background: var(--bg); color: var(--text); font: inherit; cursor: pointer; }
textarea { min-height: 120px; resize: vertical; }
input[type="hidden"] { display: none; }
input[aria-invalid="true"], select[aria-invalid="true"], textarea[aria-invalid="true"] { border-color: var(--danger); }
.form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px; }
.form-grid > .full, .form-grid > .mono, .form-grid > .form-actions, .form-grid > .form-intro, .form-grid > .form-alert { grid-column: 1 / -1; }
.form-grid > .mono { margin: 0; padding-bottom: 16px; border-bottom: 1px solid var(--line); }
.form-actions { margin-top: 24px; padding-top: 18px; border-top: 1px solid var(--line); }
.form-actions form { margin: 0; }
.field-help { display: block; margin-top: 6px; color: var(--muted); font-size: 12px; font-weight: 400; line-height: 1.5; }
.field-error { display: block; margin-top: 6px; color: var(--danger); font-size: 12px; font-weight: 400; line-height: 1.5; }
.form-alert { margin-bottom: 20px; }
.stack { display: grid; gap: 18px; }
.stack > * { margin: 0; }
.form-intro { color: var(--muted); }

.notice { padding: 12px 14px; border-radius: 7px; background: var(--soft); border: 1px solid #d9e3fb; color: #3452a1; margin-bottom: 18px; }
.notice.success { background: var(--success-bg); border-color: #c6e7d3; color: var(--success-text); }
.notice.warning { background: var(--warning-bg); border-color: #f0d5b8; color: var(--warning-text); }
.notice.error { background: var(--danger-bg); border-color: #f3d3d7; color: var(--danger); }
.badge { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 6px; background: var(--soft); color: #405cb1; font-size: 12px; font-weight: 550; white-space: nowrap; }
.badge.success { background: var(--success-bg); color: var(--success-text); }
.badge.warning { background: var(--warning-bg); color: var(--warning-text); }
.table-wrap { overflow: auto; border: 1px solid var(--line); border-radius: 8px; background: white; margin-bottom: 20px; }
.table-wrap:focus-visible { outline: 3px solid var(--blue); outline-offset: 3px; }
.table-panel { padding: 0; }
.table-panel .table-wrap { border: 0; border-radius: 0; margin: 0; }
.table-panel .pagination { border-top: 1px solid var(--line); margin: 0; padding: 14px 20px; }
.data-table { width: 100%; min-width: 650px; border-collapse: collapse; text-align: left; }
.data-table caption { text-align: left; padding: 15px 20px; font-size: 13px; font-weight: 600; border-bottom: 1px solid var(--line); }
.data-table th { background: #f8fafc; font-size: 12px; color: var(--muted); font-weight: 600; padding: 12px 20px; border-bottom: 1px solid var(--line); white-space: nowrap; }
.data-table td { padding: 16px 20px; border-bottom: 1px solid #edf0f3; font-size: 13px; vertical-align: top; }
.data-table tbody th { background: white; color: var(--text); font-size: 13px; font-weight: 550; }
.data-table tbody tr:hover, .data-table tbody tr:hover th { background: #fafbfc; }
.data-table tr:last-child td, .data-table tr:last-child th { border-bottom: 0; }
.data-table td:last-child { text-align: right; white-space: nowrap; }
.data-table .url-list { min-width: 260px; max-width: 460px; white-space: normal; }
.data-table .url-list > div { overflow-wrap: anywhere; word-break: break-word; }
.data-table .empty-state, .data-table td.empty-state { text-align: center; padding: 52px 24px; color: var(--muted); white-space: normal; }
.identity { display: flex; align-items: center; gap: 10px; }
.identity img, .avatar { width: 36px; height: 36px; border-radius: 50%; object-fit: cover; flex-shrink: 0; }
.identity strong { display: block; font-weight: 600; }
.identity small { display: block; }
.pagination { justify-content: flex-end; color: var(--muted); font-size: 13px; }
.pagination span { padding: 8px 0; }
.details-grid { display: grid; grid-template-columns: 120px minmax(0, 1fr); gap: 15px 20px; margin-bottom: 0; }
.details-grid dt { color: var(--muted); }
.details-grid dd { margin: 0; overflow-wrap: anywhere; min-width: 0; }
.danger-zone { border-color: #e6c2c8; }
.danger-zone h2 { color: var(--danger); }
.provider-list { display: grid; gap: 12px; }
.provider-card { padding: 16px; border: 1px solid var(--line); border-radius: 8px; background: #fbfcfd; }
.provider-card h3 { margin-bottom: 6px; }
.provider-card p:last-child { margin-bottom: 0; }
.provider-card form { margin-top: 12px; }
.callback-box { display: block; padding: 12px; background: var(--bg); border: 1px solid var(--line); border-radius: 7px; user-select: all; }

.auth-shell { min-height: 100vh; min-height: 100dvh; background: var(--bg); }
.auth-top { padding: 22px 32px; }
.auth-top .brand { display: inline-flex; }
.auth-main { display: grid; justify-items: center; padding: clamp(32px, 8vh, 80px) 20px 64px; }
.auth-main-wide { padding-top: 24px; padding-bottom: 32px; }
.auth-main main { width: 100%; max-width: 440px; padding: 32px; background: var(--surface); border: 1px solid var(--line); border-radius: 12px; box-shadow: 0 12px 32px rgb(16 24 40 / 5%); }
.auth-main main.auth-wide { max-width: 820px; padding: 28px; }
.auth-main .auth-wide .page-header { margin-bottom: 18px; }
.auth-main .registration-form { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px 24px; }
.registration-identity, .registration-password-grid { display: grid; grid-template-columns: 1fr; gap: 12px; align-content: start; }
.registration-password { display: grid; gap: 12px; padding-left: 24px; border-left: 1px solid var(--line); align-content: start; }
.registration-password > .muted { margin: 0; font-size: 12px; }
.registration-form .password-strength { padding: 10px 12px; border: 0; background: var(--bg); }
.registration-form .password-rules { gap: 6px 12px; margin-bottom: 8px; }
.registration-form .password-strength .field-help { font-size: 11px; }
.auth-main .registration-form > button { grid-column: 1 / -1; width: auto; min-width: 120px; justify-self: end; margin: 0; padding-left: 24px; padding-right: 24px; }
.auth-main .page-header { margin-bottom: 24px; }
.auth-main .page-header h1 { font-size: 24px; }
.auth-main section { padding: 0; border: 0; margin: 0; background: transparent; }
.auth-main form { display: grid; gap: 16px; margin-top: 18px; }
.auth-main form button { width: 100%; margin-top: 4px; }
.auth-main form .form-actions { display: grid; margin-top: 4px; padding-top: 18px; }
.auth-main form .form-actions .button, .auth-main form .form-actions button { width: 100%; }
.auth-main .muted { font-size: 13px; }
.auth-links { display: grid; gap: 8px; text-align: center; margin-top: 22px; padding-top: 18px; border-top: 1px solid var(--line); font-size: 13px; }
.auth-links p { margin: 0; }
.auth-providers { display: grid; gap: 10px; margin-top: 20px; }
.auth-providers::before { content: "或"; display: block; color: var(--muted); text-align: center; font-size: 12px; }
.auth-providers:empty { display: none; }
.auth-providers form { margin: 0; }
.auth-providers button { width: 100%; }
.footer-note { text-align: center; color: var(--muted); font-size: 13px; margin: 18px 0 0; }
.account-top { min-height: 68px; background: var(--surface); border-bottom: 1px solid var(--line); padding: 14px max(24px, calc((100vw - 1000px) / 2)); display: flex; justify-content: space-between; align-items: center; gap: 20px; }
.account-top-actions { display: flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.account-top-actions form { margin: 0; }
.account-main { max-width: 1000px; margin: 32px auto 56px; padding: 0 24px; }
.profile-panel { display: flex; align-items: center; justify-content: space-between; gap: 24px; padding: 28px; }
.profile-panel > .button { flex-shrink: 0; }
.profile-head { display: flex; align-items: center; gap: 20px; min-width: 0; }
.profile-head img { width: 72px; height: 72px; border-radius: 50%; object-fit: cover; flex-shrink: 0; }
.profile-head h2 { font-size: 22px; margin: 0 0 3px; }
.profile-head p { margin-bottom: 7px; }
.account-grid { display: grid; grid-template-columns: 1.35fr 1fr; gap: 20px; }
.account-grid section { margin-bottom: 0; }
.account-security { display: flex; align-items: center; justify-content: space-between; gap: 24px; margin-top: 20px; }
.account-security h2 { margin-bottom: 4px; }
.account-security p { margin: 0; }
.account-security > .button { flex-shrink: 0; }
.nickname-editor { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.nickname-editor form { display: flex; align-items: end; flex-wrap: wrap; gap: 8px; }
.nickname-editor form label { flex: 1 1 180px; }
.nickname-editor form button { margin-top: 6px; }
.account-editor { max-width: 560px; margin: auto; }
.form-field { display: grid; gap: 6px; }
.form-field > * { margin: 0; }
.form-field .field-error { margin-top: 0; }
.account-editor .form-actions { justify-content: flex-end; align-items: center; }
.account-editor .form-actions .button, .account-editor .form-actions button { min-width: 104px; margin: 0; }
.password-strength { padding: 16px; border: 1px solid var(--line); border-radius: 8px; background: #fafbfc; }
.password-strength-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; font-size: 13px; font-weight: 600; }
.password-strength-head output { color: var(--muted); }
.password-strength-track { height: 6px; margin: 10px 0 14px; background: #e4e9f0; border-radius: 3px; overflow: hidden; }
.password-strength-track > span { display: block; width: 0; height: 100%; background: var(--muted); transition: width .18s, background .18s; }
.password-strength[data-level="weak"] .password-strength-track > span { background: var(--danger); }
.password-strength[data-level="fair"] .password-strength-track > span { background: #b86b24; }
.password-strength[data-level="good"] .password-strength-track > span { background: var(--blue); }
.password-strength[data-level="strong"] .password-strength-track > span { background: var(--success-text); }
.password-strength[data-level="weak"] output { color: var(--danger); }
.password-strength[data-level="fair"] output { color: var(--warning-text); }
.password-strength[data-level="good"] output { color: var(--blue); }
.password-strength[data-level="strong"] output { color: var(--success-text); }
.password-rules { list-style: none; padding: 0; margin: 0 0 12px; display: grid; grid-template-columns: 1fr 1fr; gap: 8px 16px; }
.password-rules li { display: flex; justify-content: space-between; gap: 8px; color: var(--muted); font-size: 12px; }
.password-rules .rule-state { white-space: nowrap; }
.password-rules li.is-met { color: var(--success-text); }
.password-rules li.is-unmet .rule-state { color: var(--danger); }
.password-strength .field-help { margin: 0; }
.avatar-editor { max-width: 640px; margin: auto; }
.avatar-editor #preview { display: block; width: 128px; height: 128px; object-fit: cover; border-radius: 50%; margin: 24px auto; }
.avatar-editor #message { min-height: 24px; }
.avatar-editor form { margin-top: 20px; }
.avatar-editor #avatar-form > button { margin-top: 16px; }
.avatar-actions { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.avatar-actions form { margin: 0; }
.avatar-actions form button { margin-top: 0; }
.avatar-remove { margin-top: 20px; padding-top: 18px; border-top: 1px solid var(--line); }
.avatar-remove summary { cursor: pointer; color: var(--danger); font-weight: 550; }
.avatar-remove p { margin: 12px 0 0; }

@media (max-width: 1000px) {
  .sidebar { width: 200px; padding: 24px 14px; }
  .workspace { margin-left: 200px; }
  .content { padding: 28px 24px 48px; }
  .topbar { padding-left: 24px; padding-right: 24px; }
}
@media (max-width: 700px) {
  .sidebar { position: static; width: auto; max-height: none; padding: 18px 16px; border-right: 0; border-bottom: 1px solid var(--line); }
  .sidebar .brand { margin: 0 4px 14px; }
  .sidebar nav { display: flex; gap: 6px; overflow-x: auto; padding-bottom: 3px; }
  .sidebar nav a { padding: 8px 12px; white-space: nowrap; }
  .sidebar nav .sidebar-account { margin: 0 0 0 6px; padding: 8px 12px; border-top: 0; border-left: 1px solid var(--line); }
  .workspace { margin-left: 0; }
  .topbar { min-height: 52px; padding: 10px 16px; }
  .content { padding: 24px 16px 40px; }
  .page-header { align-items: flex-start; gap: 14px; flex-direction: column; }
  .page-actions { width: 100%; }
  .page-actions .button, .page-actions button { flex: 1; }
  h1 { font-size: 24px; }
  .form-grid, .account-grid { grid-template-columns: 1fr; }
  .panel, section { padding: 20px; }
  .table-panel { padding: 0; }
  .toolbar { align-items: stretch; }
  .toolbar > * { flex: 1; }
  .toolbar label:first-child { min-width: 100%; }
  .toolbar .button, .toolbar button { width: 100%; }
  .auth-top { padding: 20px; }
  .auth-main { padding: 24px 16px 40px; }
  .auth-main main, .auth-main main.auth-wide { padding: 24px 20px; }
  .auth-main .registration-form { grid-template-columns: 1fr; }
  .registration-identity, .registration-password-grid { grid-template-columns: 1fr; }
  .registration-password { padding: 16px 0 0; border-top: 1px solid var(--line); border-left: 0; }
  .auth-main .registration-form > button { width: 100%; }
  .account-main { margin: 24px auto 40px; padding: 0 16px; }
  .details-grid { grid-template-columns: 90px minmax(0, 1fr); }
  .account-top { padding: 14px 16px; flex-wrap: wrap; }
  .account-top-actions { gap: 6px; }
  .profile-head { gap: 16px; }
  .profile-panel, .account-security { align-items: flex-start; flex-direction: column; }
  .profile-panel { padding: 20px; }
  .profile-panel > .button, .account-security > .button { width: 100%; }
  .data-table th, .data-table td { padding: 14px; }
  .pagination { justify-content: center; }
  .form-actions { align-items: stretch; }
  .form-actions .button, .form-actions button { flex: 1; }
  .account-editor .form-actions .button, .account-editor .form-actions button { min-width: 0; }
  .password-rules { grid-template-columns: 1fr; }
  input:not([type="hidden"]):not([type="checkbox"]), select, textarea { font-size: 16px; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { scroll-behavior: auto !important; transition: none !important; }
}
`;

export interface PageOptions {
  layout?: 'admin' | 'auth' | 'account';
  active?: 'users' | 'clients' | 'providers' | 'mail' | 'registration' | 'appearance';
  authWide?: boolean;
  siteTitle?: string;
  description?: string;
  actions?: string;
  topActions?: string;
  status?: number;
}

const returnPaths = new Set([
  '/', '/authorize', '/admin', '/admin/users', '/admin/users/new', '/admin/users/edit',
  '/admin/clients', '/admin/clients/new', '/admin/clients/edit', '/admin/providers', '/admin/mail',
  '/admin/registration', '/admin/appearance', '/account/avatar', '/account/password', '/account/profile', '/account/email', '/account/email/confirm',
]);

/** Only allow local GET destinations; never accept an external return URL. */
export function safeReturnTo(value: string | null | undefined, fallback = ''): string {
  if (!value || value.length > 4096 || !value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return fallback;
  try {
    const parsed = new URL(value, 'https://return.invalid');
    if (parsed.origin !== 'https://return.invalid' || !returnPaths.has(parsed.pathname)) return fallback;
    return parsed.pathname + parsed.search;
  } catch {
    return fallback;
  }
}

export function renderErrorPage(title: string, message: string, status = 400, backHref = '/', backLabel = '返回登录页', siteTitle?: string) {
  return renderPage(title, '<section class="panel"><p class="notice error" role="alert">' + escape(message) + '</p><a class="button secondary" href="' + escape(backHref) + '">' + escape(backLabel) + '</a></section>', {layout: 'auth', status, siteTitle});
}

export function renderPage(title: string, body: string, options: PageOptions = {}) {
  const siteTitle=options.siteTitle || 'Misaka SSO';
  const brand = '<a class="brand" href="/" aria-label="'+escape(siteTitle)+' 首页"><span class="brand-mark" aria-hidden="true"></span><span class="brand-text">'+escape(siteTitle)+'</span></a>';
  const heading = '<header class="page-header"><div><h1>' + escape(title) + '</h1>' + (options.description ? '<p>' + escape(options.description) + '</p>' : '') + '</div>' + (options.actions ? '<div class="page-actions">' + options.actions + '</div>' : '') + '</header>';
  let content: string;
  if (options.layout === 'admin') {
    const links = [['users', '/admin', '用户管理'], ['clients', '/admin/clients', '应用管理'], ['providers', '/admin/providers', '身份渠道'], ['mail', '/admin/mail', '邮件设置'], ['registration', '/admin/registration', '注册设置'], ['appearance', '/admin/appearance', '界面设置']];
    content = '<aside class="sidebar">' + brand + '<nav aria-label="管理导航">' + links.map(([key, url, label]) => '<a href="' + url + '" ' + (options.active === key ? 'aria-current="page"' : '') + '>' + label + '</a>').join('') + '<a class="sidebar-account" href="/">我的账户</a></nav></aside><div class="workspace"><header class="topbar"><span>管理后台</span></header><main class="content" id="main" tabindex="-1">' + heading + body + '</main></div>';
  } else if (options.layout === 'auth') {
    content = '<div class="auth-shell"><header class="auth-top">' + brand + '</header><div class="' + (options.authWide ? 'auth-main auth-main-wide' : 'auth-main') + '"><main id="main" tabindex="-1"' + (options.authWide ? ' class="auth-wide"' : '') + '>' + heading + body + '</main></div></div>';
  } else {
    const topActions=options.topActions || '<a class="button secondary small" href="/">返回账户中心</a>';
    content = '<header class="account-top">' + brand + '<div class="account-top-actions">' + topActions + '</div></header><main class="account-main" id="main" tabindex="-1">' + heading + body + '</main>';
  }
  const documentTitle=title+' · '+siteTitle;
  return new Response('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' + escape(documentTitle) + '</title><style>' + styles + '</style></head><body><a class="skip-link" href="#main">跳到主要内容</a>' + content + '</body></html>', {status: options.status || 200, headers: {'Content-Type': 'text/html; charset=utf-8'}});
}
