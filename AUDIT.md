# Security Audit – Recipe API

## 1. Overview
This audit verifies password storage, authentication, authorization (ownership and admin), and middleware coverage for the recipe API.

## 2. Password Storage
- Inspected `users` table in the database.
- Password field values look like `pbkdf2:sha256:...`, not readable passwords.
- **Conclusion:** Passwords are stored as secure hashes, not plaintext.

## 3. Authentication
- Anonymous request to a protected route → `401 UNAUTHORIZED` with `"Authorization header with Bearer token required"`.
- Expired token → `401 UNAUTHORIZED` with `"token expired, please log in again"`.
- Valid login → returns JWT including `sub` (user id) and `role` claims.

- **Conclusion:** Authentication and token expiry are enforced correctly.

## 4. Authorization – Updates (`PATCH /recipes/<id>`)
- Tests: owner, non-owner normal users, admin, all against the same recipe id.
- Observed: all authenticated users receive `200 OK` when patching the same recipe, regardless of ownership.
- **Conclusion:** Missing ownership check; route should require the recipe owner or an admin.

## 5. Authorization – Deletes (`DELETE /recipes/<id>`)
- Tests: anonymous request, non-owner normal users, admin, all against the same recipe id.
- Observed:
  - Anonymous / malformed `Authorization` header → `401 UNAUTHORIZED` with `"Authorization header with Bearer token required"`.
  - Authenticated non-owner users → `403 FORBIDDEN` with `"forbidden: you do not own this recipe"`.
  - Admin user → `204 NO CONTENT` and recipe deleted.
- **Conclusion:** Route correctly enforces authentication and ownership; only the owner or an admin can delete a recipe.

## 6. Middleware / Decorators
- Authentication and ownership checks for protected routes (e.g., `DELETE /recipes/<id>`) are implemented via shared middleware.
- `PATCH /recipes/<id>` currently bypasses the ownership middleware.
- **Conclusion:** Middleware coverage is mostly centralized; `PATCH /recipes/<id>` should be updated to use the same shared ownership checks as DELETE.
