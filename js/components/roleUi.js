import { getRoleMeta } from '../core/roles.js';
import { esc, icon } from '../dom.js';

export function roleKeyFor(role) {
  return getRoleMeta(role).key;
}

export function renderRoleChip(role, { labelOverride = '', iconOverride = '' } = {}) {
  const meta = getRoleMeta(role);
  return `
    <span class="role-chip role-chip-${meta.key}">
      ${icon(iconOverride || meta.iconName, 'ng-icon ng-icon-xs')}
      <span>${esc(labelOverride || meta.label)}</span>
    </span>`;
}

export function renderRoleNoticeBar(role, contentHtml, { iconOverride = '', roleAttr = 'note' } = {}) {
  const meta = getRoleMeta(role);
  return `
    <div class="role-notice-bar ${meta.key}-bar" role="${esc(roleAttr)}">
      ${icon(iconOverride || meta.iconName, 'ng-icon ng-icon-sm')}
      <div>${contentHtml}</div>
    </div>`;
}

export function renderAdminOnlyBadge(text = 'Admin Only') {
  return `<span class="role-chip role-chip-admin">${icon('lock', 'ng-icon ng-icon-xs')}<span>${esc(text)}</span></span>`;
}
