# Security baseline – Mon Nov 30 20:17:13 CST 2026
GET /recipes → 200 OK, returns all recipes including is_public: false ones (no auth)
DELETE /recipes/1 → 204 NO CONTENT, recipe 1 removed (no auth)
DELETE /recipes/<id> is discoverable via 405 Allow header; once known, any anonymous user can call it (obscurity is not protection).

