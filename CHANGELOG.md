# Changelog

All notable changes to Orbit Admin are recorded here.

## [Unreleased]

### Fixed

- Resolve the optional encrypted-audit dependency through Orbit's `orbit-projects-storage`
  distribution.

- Use Core's keyword-only fields when returning Admin CLI control action results.
- Run the dashboard workflow from the checked-out repository root.
- Delegate `/admin` routing and authorization to Core, and configure the shared operations rate
  limit through the Core Admin boundary.
