# Architecture and boundaries

Orbit Admin has two independent parts: a static TypeScript dashboard and an optional Python plugin.
The dashboard reads Core's authenticated operations API and does not expose operational mutations.
The plugin adds routes for explicitly configured business resources and optional auditing. Core
continues to own application lifecycle, route authentication, and operational endpoints.

Browser CRUD writes are disabled unless the application configures the plugin with a CSRF secret.
Configured resources declare read and create fields; optional field permissions and server-loaded
authorization context further restrict access. SQL-backed resources use the application's
`SQLDatabase` and leave its lifecycle with the application.

Audit history can be process-local or written to SQL. SQL audit persistence follows the resource
mutation and does not share an atomic transaction with it. Encrypted object delta storage is also
separate from the database transaction. The package does not provide an identity provider,
database driver, transactional outbox, or durable cross-resource transaction.
