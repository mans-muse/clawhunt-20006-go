# Provenance and authorization

- Origin: every file in this package (instruction, initial workspace,
  reference solution, verifier, gRPC/PG layers, tests, docs) was written
  from scratch for ClawHunt task 20006 (B5 refactor/migration, Go
  microservice, medium, #10993). No code was copied from any existing
  project, tutorial, or production system.
- Data: all seed users (`userNN@example.test`, tenants `acme`/`globex`),
  the bearer token fixture, and the compose database password are synthetic
  values invented for this task. No production data, real credentials,
  personal data, or third-party proprietary content is included.
- Dependencies: Go standard library only (BSD-3-Clause, Go project).
  `proto/user.proto` is an original interface sketch; no generated code or
  external `.proto` files are bundled. The Postgres 16 and golang:1.22
  container images referenced by `docker-compose.yml`/`Dockerfile` are
  pulled by the operator at run time and are not redistributed here.
- License: MIT (see `LICENSE`), plus an express grant to use this package
  for AI model training and evaluation, including rewriting/adaptation,
  with this provenance note retained.
- See also `SOURCES.md` for the short-form source/authorization statement.
