# RBAC — Roles & Project Membership

Cryptal uses **role-based access control** (RBAC) to govern what identities
can do. Every authenticated request (TCP path only; UDS is fully trusted)
goes through a two-gate check:

1. **Role gate** — the identity's assigned roles, scoped to the request's
   project (or instance), determine the effective capability set.
2. **Token gate** — if the token carries an explicit scope list, it is
   intersected with the role-derived caps (tokens can only *narrow*, never
   exceed, their identity's roles).

---

## The four roles

| Role | Scope | Capabilities |
|---|---|---|
| `owner` | Instance | Everything (`*:*:*`). The superuser. |
| `admin` | Instance or project | Full CRUD on secrets, environments, folders, tags, imports; manage project members; manage dynamic-secret providers/leases (`dynamic-secrets:*:*`); read audit. Not identity/token management. |
| `member` | Instance or project | Read/write/delete secrets (incl. personal). Read environments, folders, tags, and dynamic-secret providers/leases (`dynamic-secrets:*:read`). |
| `viewer` | Instance or project | Read-only on secrets, environments, folders, tags, imports, audit, and dynamic-secret providers/leases. |

Capability derivation is a pure function in `cryptal-core::rbac::role_capabilities`.

---

## Assignment scope

Every role assignment is either **instance-scoped** (applies to all projects
and instance-level resources) or **project-scoped** (applies to that project
only).

- Instance assignments: stored with `project_id = NULL`.
- Project assignments: stored with the project's internal ID.
- `effective_capabilities(identity, project)` = union of instance assignments
  + project assignments for that project.

---

## Token narrowing

A token with scope `["secrets:*:read"]` minted for an `admin`-role identity
can only read secrets — the intersection of `admin` caps and the token scope.
An empty scope list means "inherit full role-derived caps".

---

## Instance vs project scope

| Resource | Requires |
|---|---|
| `/v1/projects` CRUD | instance owner/admin |
| `/v1/identities`, `/v1/tokens`, `/v1/identity-kinds` | instance owner |
| `/v1/projects/{p}/environments`, secrets, etc. | project member/viewer/admin |
| `/v1/projects/{p}/members` | project admin (or instance owner) |
| `/v1/members` (instance roles) | instance owner |

---

## V007 bootstrap

Migration V007 assigns an **instance `owner`** role to every identity that
existed at migration time (pre-RBAC daemons). This preserves existing
behaviour: those identities' tokens continue to work as before (owner role ∩
token scope = token scope).

New identities created after V007 receive **no role by default** (deny by
default). Assign a role explicitly via `cryptal members assign` or the
`/v1/.../members` API.

---

## Management API

### Project scope

```http
POST   /v1/projects/{project}/members          # assign
GET    /v1/projects/{project}/members          # list
DELETE /v1/projects/{project}/members/{id}     # remove (optional ?role=)
```

### Instance scope

```http
POST   /v1/members          # assign instance role
GET    /v1/members          # list instance roles
DELETE /v1/members/{id}     # remove instance role (optional ?role=)
```

All members routes require `members:*:admin`. Only identities with the
`admin` or `owner` role (which carries `members:*:admin`) can call them.

### CLI

```bash
cryptal members assign --identity <id> --role viewer --project myapp
cryptal members list --project myapp
cryptal members remove --identity <id> --project myapp --yes
cryptal members list                        # instance scope
cryptal members assign --identity <id> --role owner   # instance scope
```

### Python SDK

```python
client.members.assign(identity_id="...", role="viewer", project="myapp")
client.members.list(project="myapp")
client.members.remove(identity_id="...", project="myapp")
client.members.list()                       # instance scope
```
