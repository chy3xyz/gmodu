//! Multi-portal RBAC catalog and tenant isolation.
//!
//! Roles are coarse portal identities (`admin|ops|member`); permissions are
//! fine-grained codes (`order:cancel`). A request can satisfy a permission
//! either through its token's `permissions` claim or through any role-to-
//! permission edge in the catalog. Tenant headers are never trusted blindly:
//! when present they must equal the signed tenant claim.

use std.str
use std.collections.{Dict}
use core.problem
use api.jwt.{Claims, any_token}

pub struct PortalPolicy {
    pub portal: str,
    pub roles: str,
}

pub struct RbacCatalog {
    pub grants: Dict,
    pub portals: Vec[PortalPolicy],
}

impl RbacCatalog {
    pub fn new() -> RbacCatalog {
        RbacCatalog { grants: Dict.new(), portals: Vec[PortalPolicy].new() }
    }

    /// Deep copy so a static catalog slot can be handed to a Router without
    /// moving out of `static mut` under the strict drop checker.
    pub fn clone(self) -> RbacCatalog {
        RbacCatalog { grants: self.grants.clone(), portals: self.portals.clone() }
    }

    pub fn grant(mut self, role: str, permission: str) {
        self.grants.set(role + "|" + permission, "1")
    }

    pub fn portal(mut self, take portal: str, take roles: str) {
        self.portals.push(PortalPolicy { portal: portal, roles: roles })
    }

    /// Returns `""` on allow, or a canonical error code from `core.problem`.
    pub fn check(self, claims: Claims, permission: str, required_roles: str, tenant_hdr: str) -> str {
        if str.len(tenant_hdr) > 0 && !str.eq(tenant_hdr, claims.tenant) {
            return problem.ERR_TENANT_MISMATCH
        }
        if str.len(required_roles) > 0 && !any_token(claims.roles, required_roles) {
            return problem.ERR_FORBIDDEN
        }
        var pi: i64 = 0
        while pi < self.portals.len() {
            let p = self.portals[pi]
            if str.eq(p.portal, claims.aud) && str.len(p.roles) > 0 && !any_token(claims.roles, p.roles) {
                return problem.ERR_FORBIDDEN
            }
            pi += 1
        }
        if str.len(permission) == 0 { return "" }
        if any_token(claims.permissions, permission) { return "" }
        let roles = str.split(claims.roles, "|")
        var ri: i64 = 0
        while ri < roles.len() {
            let role = str.trim(roles.get(ri))
            if self.grants.contains(role + "|" + permission) { return "" }
            ri += 1
        }
        problem.ERR_FORBIDDEN
    }
}
