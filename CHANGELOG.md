# Changelog

All notable changes to Orbit Admin are recorded here.

## [Unreleased]

### Fixed

- Remove dated local validation results from public project documentation.
- Remove current publication-status wording from package guides.
- Use Core's keyword-only fields when returning Admin CLI control action results.
- Run the dashboard workflow from the checked-out repository root.
- Delegate `/admin` routing and authorization to Core, and configure the shared operations rate
  limit through the Core Admin boundary.
- Replace manifest and source-tree inventories with a concise description of the dashboard, Python
  plugin, and their transaction and authorization boundaries.
