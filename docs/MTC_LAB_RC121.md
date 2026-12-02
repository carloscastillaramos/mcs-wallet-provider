# RC121 — Consumo candidato de autorización de emisión

Ruta M2M separada, mismos requisitos de Cognito, allowlist y scope de Certify. QA explícito, flag off por defecto, lifecycle obligatorio. DDL `sql/RC121_INSTITUTIONAL_ISSUANCE_CONSUMPTION_QA.sql` **no es migración Flyway** y no se ejecuta en la BD existente. El script `scripts/tools/rc121_postgres_check.py` valida el SQL exacto en un contenedor desechable sin conectividad. No equivale a una prueba HTTP de autorización Cognito. Ver `scripts/docs/RC121_OPERACION.md`.
