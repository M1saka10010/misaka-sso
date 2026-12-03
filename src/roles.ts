export const roleNames = {owner:'主人', admin:'管理员', user:'用户', guest:'访客'} as const;
export type Role = keyof typeof roleNames;
export const isRole = (role:string): role is Role => Object.hasOwn(roleNames,role);
export const roleLabel = (role:Role) => roleNames[role];
export const isStaff = (role:string) => role==='owner' || role==='admin';
export const canManageRole = (actor:string,target:string) =>
  (actor==='owner' && isRole(target)) || (actor==='admin' && (target==='user' || target==='guest'));
